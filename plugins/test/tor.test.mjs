/** Tests the plugin with stand-ins for systemd, NetworkManager and Tor. The helper has its own tests in Go. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { afterEach, beforeEach, test } from 'node:test';

const FAKES = {
	nmcli: 'echo "nmcli $*" >> "$T/log"; case "$*" in *" add "*) touch "$T/profile";; *delete*) rm "$T/profile" || exit 10;; esac',
	'systemd-run': 'echo "systemd-run $*" >> "$T/log"; touch "$T/service"',
	systemctl: 'case "$*" in *is-active*) [ -e "$T/service" ] && echo active || { echo inactive; exit 3; };; *stop*) rm -f "$T/service";; *NRestarts*) cat "$T/restarts" 2>/dev/null || echo 0;; esac',
	journalctl: 'echo "Dec 24 15:00:00.000 [warn] Something is broken."; echo "Tor ended: exit status 1"',
	getent: '[ -e "$T/service" ] && [ ! -e "$T/bypassed" ] && echo "198.18.54.2 STREAM" || exit 2',
};
const FAKE_TOR = '#!/bin/sh\nwhile [ "$1" != -f ]; do shift; done\ngrep -q Nonsense "$2" && { echo "Dec 24 15:00:00.000 [warn] Failed to parse/validate config: Unknown option \'Nonsense\'."; exit 1; }\nexit 0\n';

let temp;
let plugin;
let waiting;
let counter;

beforeEach(() => {
	temp = mkdtempSync(path.join(tmpdir(), 'own-vpn-tor-'));
	mkdirSync(path.join(temp, 'own-vpn-tor'));
	mkdirSync(path.join(temp, 'plugin'));
	cpSync(path.join(import.meta.dirname, '../tor/plugin.mjs'), path.join(temp, 'plugin/plugin.mjs'));
	for (const [name, script] of [...Object.entries(FAKES).map(([n, s]) => [n, `#!/bin/sh\n${s}\n`]), [`plugin/tor-${process.arch}`, FAKE_TOR]]) {
		writeFileSync(path.join(temp, name), script);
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
	counter = 0;
	plugin = spawn(process.execPath, [path.join(temp, 'plugin/plugin.mjs')], {
		env: { PATH: `${temp}:${process.env.PATH}`, T: temp, XDG_RUNTIME_DIR: temp, OWN_VPN_DATA: temp, OWN_VPN_TEST_POLL: '50', OWN_VPN_TEST_PATIENCE: '1000' },
		stdio: ['pipe', 'pipe', 'inherit'],
	});
	createInterface({ input: plugin.stdout }).on('line', (line) => {
		const { id, result, error } = JSON.parse(line);
		if (id) error ? waiting.get(id).reject(new Error(error)) : waiting.get(id).resolve(result);
	});
}
const stop = () => new Promise((resolve) => plugin.once('close', resolve).stdin.end());
const call = (method, params = {}) => new Promise((resolve, reject) => {
	waiting.set(++counter, { resolve, reject });
	plugin.stdin.write(`${JSON.stringify({ id: counter, method, params })}\n`);
});
const row = async () => (await call('list')).connections[0];
const mark = (name, text = '') => writeFileSync(path.join(temp, name), text);
const status = (value) => mark('own-vpn-tor/status.json', JSON.stringify(value));
const has = (name) => existsSync(path.join(temp, name));
const log = () => readFileSync(path.join(temp, 'log'), 'utf8');
async function eventually(check) {
	for (let i = 0; i < 150; i++) {
		if (await check()) return;
		await new Promise((r) => setTimeout(r, 20));
	}
	assert.fail('did not happen');
}

test('changes the routes only when Tor is connected', async () => {
	status({ progress: 45 });
	const connecting = call('connect', { id: 'tor' });
	await eventually(async () => (await row()).server === '45 %');
	assert.ok(!has('profile'));
	status({ progress: 100, ready: true });
	await connecting;
	const { state, exclusive, role } = await row();
	assert.deepEqual({ state, exclusive, role }, { state: 'on', exclusive: true, role: 'tunnel' });
	assert.match(log(), /add save no type tun .* ipv4\.gateway 198\.18\.54\.2 ipv4\.route-metric 1 ipv4\.routes .* ipv4\.dns 198\.18\.54\.2 ipv4\.dns-priority -50/);
	assert.doesNotMatch(log(), /from \S+ table 254/, 'only local addresses may use the routes of the network');

	await stop();
	assert.ok(has('service'), 'keeps running without the app');
	start();
	assert.equal((await row()).state, 'on');
	status({ progress: 10 });
	assert.equal((await row()).state, 'connecting', 'after a crash');
	await call('disconnect', { id: 'tor' });
	assert.equal((await row()).state, 'off');
	assert.ok(!has('profile') && !has('service'));
});

test('explains failures and leaves nothing behind', async () => {
	const fails = async (message) => {
		await assert.rejects(call('connect', { id: 'tor' }), message);
		assert.ok(!has('profile') && !has('service'));
	};
	status({ progress: 5, problem: 'No route to host' });
	await fails({ message: 'Could not connect to the Tor network. No route to host' });
	mark('restarts', '3');
	await fails({ message: 'Tor does not start. Something is broken.' });
	status({ progress: 100, filtered: true });
	await fails(/reverse path filter is strict/);
	status({ progress: 100, ready: true });
	mark('bypassed');
	await fails(/Another program manages the DNS/);
});

test('can be cancelled', async () => {
	status({ progress: 20 });
	const connecting = assert.rejects(call('connect', { id: 'tor' }), /cancelled/);
	await eventually(async () => (await row()).state === 'connecting' && has('service'));
	await call('disconnect', { id: 'tor' });
	await connecting;
	assert.ok(!has('profile') && !has('service'));
});

test('checks the options', async () => {
	assert.equal((await call('settings'))[0].value, '');
	await call('save', { values: { options: 'UseBridges 1' } });
	await assert.rejects(call('save', { values: { options: 'Nonsense 1' } }), { message: "Tor does not accept these options. Unknown option 'Nonsense'." });
	assert.equal((await call('settings'))[0].value, 'UseBridges 1\n', 'keeps the old ones');
});
