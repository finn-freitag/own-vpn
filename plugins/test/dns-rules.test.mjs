/** Tests the plugin with stand-ins for systemd and NetworkManager. The helper has its own tests in Go. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { afterEach, beforeEach, test } from 'node:test';

const FAKES = {
	nmcli: 'echo "nmcli $*" >> "$T/log"; case "$*" in *" add "*) touch "$T/profile";; *delete*) rm "$T/profile" || exit 10;; esac',
	'systemd-run': 'echo "systemd-run $*" >> "$T/log"; [ -e "$T/slow" ] && sleep 0.3; [ -e "$T/broken" ] && { echo "Job failed" >&2; exit 1; }; touch "$T/service"',
	systemctl: 'case "$*" in *is-active*) [ -e "$T/service" ] && echo active || { echo inactive; exit 3; };; *stop*) rm -f "$T/service";; *kill*) echo reload >> "$T/log";; esac',
	journalctl: 'echo "own-vpn-dns.service: Failed"; echo "Error: Connection activation failed: no reason"',
	getent: '[ -e "$T/service" ] && [ ! -e "$T/bypassed" ] && echo "198.18.53.2 STREAM" || exit 2',
	resolvectl: 'exit 1',
};

let temp;
let plugin;
let waiting;
let events;
let counter;

beforeEach(() => {
	temp = mkdtempSync(path.join(tmpdir(), 'own-vpn-dns-'));
	for (const [name, script] of Object.entries(FAKES)) {
		writeFileSync(path.join(temp, name), `#!/bin/sh\n${script}\n`);
		chmodSync(path.join(temp, name), 0o755);
	}
	start();
});
afterEach(async () => {
	await stop();
	rmSync(temp, { recursive: true, force: true });
});

function start() {
	waiting = new Map();
	events = [];
	counter = 0;
	plugin = spawn(process.execPath, [path.join(import.meta.dirname, '../dns-rules/plugin.mjs')], {
		env: { PATH: `${temp}:${process.env.PATH}`, T: temp, OWN_VPN_DATA: temp, OWN_VPN_TEST_POLL: '50' },
		stdio: ['pipe', 'pipe', 'inherit'],
	});
	createInterface({ input: plugin.stdout }).on('line', (line) => {
		const { id, result, error, event } = JSON.parse(line);
		if (event) return events.push(event);
		error ? waiting.get(id).reject(new Error(error)) : waiting.get(id).resolve(result);
	});
}
const stop = () => new Promise((resolve) => plugin.once('close', resolve).stdin.end());
const call = (method, params = {}) => new Promise((resolve, reject) => {
	waiting.set(++counter, { resolve, reject });
	plugin.stdin.write(`${JSON.stringify({ id: counter, method, params })}\n`);
});
const row = async () => (await call('list')).connections[0];
const mark = (name) => writeFileSync(path.join(temp, name), '');
const has = (name) => existsSync(path.join(temp, name));
const read = (name) => readFileSync(path.join(temp, name), 'utf8');
async function eventually(check) {
	for (let i = 0; i < 150; i++) {
		if (await check()) return;
		await new Promise((r) => setTimeout(r, 20));
	}
	assert.fail('did not happen');
}

test('starts and stops', async () => {
	assert.equal((await row()).state, 'off');
	await call('connect', { id: 'rules' });
	assert.equal((await row()).state, 'on');
	assert.match(read('log'), /nmcli connection add save no type tun .* ipv4\.dns 198\.18\.53\.2 ipv4\.dns-priority -100/);
	assert.match(read('log'), /ExecStartPre="\S+\/nmcli" --wait 15 connection up own-vpn-dns/);
	assert.deepEqual(JSON.parse(read('config.json')).block, []);
	await stop();
	assert.ok(has('service'), 'keeps running without the app');
	start();
	assert.equal((await row()).state, 'on');
	await call('disconnect', { id: 'rules' });
	assert.equal((await row()).state, 'off');
	assert.ok(!has('profile') && !has('service'));
});

test('explains failures and leaves nothing behind', async () => {
	mark('broken');
	await assert.rejects(call('connect', { id: 'rules' }), { message: 'The DNS rules could not be started. Error: Connection activation failed: no reason' });
	assert.ok(!has('profile'));
	rmSync(path.join(temp, 'broken'));
	mark('bypassed');
	await assert.rejects(call('connect', { id: 'rules' }), /Another program manages the DNS/);
	assert.ok(!has('profile') && !has('service'));
});

test('can be cancelled', async () => {
	mark('slow');
	const connecting = assert.rejects(call('connect', { id: 'rules' }), /cancelled/);
	await eventually(async () => (await row()).state === 'connecting');
	await call('disconnect', { id: 'rules' });
	await connecting;
	assert.ok(!has('profile') && !has('service'));
	assert.equal((await row()).state, 'off');
});

test('notices when the rules lose their effect', async () => {
	await call('connect', { id: 'rules' });
	assert.equal((await row()).server, '');
	mark('bypassed');
	await eventually(async () => /no effect/.test((await row()).server));
	rmSync(path.join(temp, 'bypassed'));
	await eventually(async () => (await row()).server === '');
	events.length = 0;
	rmSync(path.join(temp, 'service'));
	await eventually(() => events.includes('change'));
	assert.equal((await row()).state, 'off');
});

test('cleans up what the user enters', async () => {
	const values = {
		mode: 'block',
		block: '# comment\nhttps://Ads.Example.com/page\n*.bücher.test\n\nads.example.com\nzip',
		allow: '.good.test.',
		redirects: 'nas.home 192.168.1.5\nnas.home = fd00::5\nold.test → new.test',
		lists: 'https://lists.test/a\nhttps://lists.test/b',
	};
	await call('save', { values });
	const { routes, ...config } = JSON.parse(read('config.json'));
	assert.deepEqual(config, {
		block: ['ads.example.com', 'xn--bcher-kva.test', 'zip'],
		allow: ['good.test'],
		redirects: [{ domain: 'nas.home', target: '192.168.1.5' }, { domain: 'nas.home', target: 'fd00::5' }, { domain: 'old.test', target: 'new.test' }],
		lists: ['https://lists.test/a', 'https://lists.test/b'],
		strict: false,
	});
	const fields = Object.fromEntries((await call('settings')).map((f) => [f.name, f.value]));
	await call('save', { values: fields });
	assert.deepEqual(JSON.parse(read('config.json')), { ...config, routes }, 'saving the form again changes nothing');

	for (const [name, value, message] of [
		['block', 'two words', /"two words" is not a domain/],
		['allow', '192.168.1.1', /is not a domain/],
		['redirects', 'nas.home', /Write a domain and its target/],
		['redirects', 'a.test a.test', /leads to itself/],
		['lists', 'file:///etc/passwd', /not the address of a blocklist/],
	]) await assert.rejects(call('save', { values: { ...fields, [name]: value } }), message);
	assert.deepEqual(JSON.parse(read('config.json')).lists, config.lists);
});

test('shows the number of domains and lists that failed', async () => {
	await call('save', { values: { block: 'a.test', lists: 'https://lists.test/a' } });
	await call('connect', { id: 'rules' });
	writeFileSync(path.join(temp, 'status.json'), JSON.stringify({ domains: 1234, failed: { 'https://lists.test/a': 'x', 'https://old.test': 'x' } }));
	const { kind, server } = await row();
	assert.equal(`${kind} · ${server}`, '1,235 domains blocked · 1 blocklist could not be loaded');
});

test('passes on the DNS servers of other plugins', async () => {
	await call('connect', { id: 'rules' });
	const dns = [{ domains: ['corp.test'], servers: ['10.0.0.1'] }];
	const reloads = () => read('log').split('\n').filter((l) => l === 'reload').length;
	const before = reloads();
	await call('list', { dns });
	await call('list', { dns });
	assert.deepEqual(JSON.parse(read('config.json')).routes, dns);
	assert.equal(reloads(), before + 1, 'only after a change');
});
