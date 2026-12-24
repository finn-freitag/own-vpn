/** Tests the plugin with a stand-in for the tailscale program that behaves like version 1.106. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { afterEach, beforeEach, test } from 'node:test';

const FAKE = `#!${process.execPath}
const fs = require('fs');
const file = process.env.FAKE_STATE;
const s = JSON.parse(fs.readFileSync(file, 'utf8'));
const args = process.argv.slice(2);
const save = () => fs.writeFileSync(file, JSON.stringify(s));
const fail = (text) => { console.error(text); process.exit(1); };
if (s.stopped) fail("failed to connect to local tailscaled; it doesn't appear to be running (sudo systemctl start tailscaled ?)");
const peers = { k1: { ID: 'n1', HostName: 'berlin', ExitNodeOption: true, Online: true, TailscaleIPs: ['100.64.0.2'] },
	k2: { ID: 'n2', HostName: 'paris', ExitNodeOption: true, Online: false, TailscaleIPs: ['100.64.0.3'] },
	k3: { ID: 'n3', HostName: 'laptop', ExitNodeOption: false, Online: true, TailscaleIPs: ['100.64.0.4'] },
	k4: { ID: 'n4', HostName: 'mullvad', ExitNodeOption: true, Online: true, Location: { City: 'Oslo' }, TailscaleIPs: ['100.64.0.5'] } };
const on = s.BackendState === 'Running';
if (args[0] === 'status') return console.log(JSON.stringify({ BackendState: s.BackendState, CurrentTailnet: on ? { Name: 'example.test', MagicDNSSuffix: 'tail1.test', MagicDNSEnabled: s.prefs.CorpDNS !== null } : null, Peer: on ? peers : null }));
if (args[0] === 'debug') return console.log(JSON.stringify(s.prefs));
s.log.push(args.join(' ')); save();
if (s.prefs.OperatorUser !== ${JSON.stringify(userInfo().username)}) fail('Access denied: checkprefs access denied\\n\\nUse sudo');
const option = (name) => args.map((a) => a.split('=')).find(([n]) => n === '--' + name)?.[1];
if (args[0] === 'set') {
	if (option('exit-node') !== undefined) s.prefs.ExitNodeID = Object.values(peers).find((p) => p.TailscaleIPs[0] === option('exit-node'))?.ID ?? '';
	if (option('accept-routes')) s.prefs.RouteAll = option('accept-routes') === 'true';
	if (option('accept-dns')) s.prefs.CorpDNS = option('accept-dns') === 'true';
	if (option('exit-node-allow-lan-access')) s.prefs.ExitNodeAllowLANAccess = option('exit-node-allow-lan-access') === 'true';
	save();
} else if (args[0] === 'down') { s.BackendState = 'Stopped'; s.prefs.WantRunning = false; save(); }
else if (args[0] === 'up') {
	const finish = () => { if (option('login-server')) s.prefs.ControlURL = option('login-server'); s.BackendState = 'Running'; s.prefs.WantRunning = true; s.prefs.LoggedOut = false; save(); };
	if (s.BackendState !== 'NeedsLogin') finish();
	else { console.error('\\nTo authenticate, visit:\\n\\n\\thttps://login.example.test/abc\\n'); if (s.hang) setInterval(() => {}, 1000); else setTimeout(finish, 50); }
}`;

let temp;
let plugin;
let events;
let waiting;
let counter;

beforeEach(() => {
	temp = mkdtempSync(path.join(tmpdir(), 'own-vpn-tailscale-'));
	writeFileSync(path.join(temp, 'tailscale'), FAKE);
	chmodSync(path.join(temp, 'tailscale'), 0o755);
	set({ BackendState: 'NeedsLogin', log: [], prefs: { ControlURL: '', CorpDNS: true, ExitNodeID: '', LoggedOut: true, OperatorUser: userInfo().username } });
	start();
});
afterEach(async () => {
	await stop();
	rmSync(temp, { recursive: true, force: true });
});

const state = () => JSON.parse(readFileSync(path.join(temp, 'state'), 'utf8'));
const set = (s) => writeFileSync(path.join(temp, 'state'), JSON.stringify(s));
const change = (changes) => set({ ...state(), ...changes });

function start(PATH = temp) {
	events = [];
	waiting = new Map();
	counter = 0;
	plugin = spawn(process.execPath, [path.join(import.meta.dirname, '../tailscale/plugin.mjs')], {
		env: { PATH, OWN_VPN_DATA: temp, FAKE_STATE: path.join(temp, 'state'), OWN_VPN_TEST_POLL: '100' },
		stdio: ['pipe', 'pipe', 'inherit'],
	});
	createInterface({ input: plugin.stdout }).on('line', (line) => {
		const { id, result, error, event, url } = JSON.parse(line);
		if (event) return events.push(url ?? event);
		error ? waiting.get(id).reject(new Error(error)) : waiting.get(id).resolve(result);
	});
}
const stop = () => new Promise((resolve) => plugin.once('close', resolve).stdin.end());
const call = (method, params = {}) => new Promise((resolve, reject) => {
	waiting.set(++counter, { resolve, reject });
	plugin.stdin.write(`${JSON.stringify({ id: counter, method, params })}\n`);
});
const states = async () => Object.fromEntries((await call('list')).connections.map((c) => [c.name, c.state]));

test('explains what is missing', async () => {
	change({ prefs: { ...state().prefs, OperatorUser: '' } });
	assert.equal((await call('list')).command, `sudo tailscale set --operator=${userInfo().username}`);
	change({ stopped: true });
	assert.equal((await call('list')).command, 'sudo systemctl enable --now tailscaled');
	await stop();
	start('/does/not/exist');
	assert.match((await call('list')).problem, /not installed/);
});

test('logs in, uses exit nodes and disconnects', async () => {
	assert.deepEqual(await states(), { Tailnet: 'off' });
	await call('connect', { id: 'tailnet' });
	assert.ok(events.includes('https://login.example.test/abc'));
	assert.deepEqual(await states(), { Tailnet: 'on', berlin: 'off', paris: 'off' }, 'no Mullvad, no normal devices');

	assert.deepEqual((await call('list')).connections[0].dns, { domains: ['tail1.test'], servers: ['100.100.100.100'] });

	await call('connect', { id: 'exit:n1' });
	assert.deepEqual(await states(), { Tailnet: 'on', berlin: 'on', paris: 'off' });
	await call('disconnect', { id: 'exit:n1' });
	assert.deepEqual(await states(), { Tailnet: 'on', berlin: 'off', paris: 'off' });

	await call('connect', { id: 'exit:n1' });
	await call('disconnect', { id: 'tailnet' });
	assert.deepEqual(await states(), { Tailnet: 'off', berlin: 'off', paris: 'off' }, 'exit nodes stay in the list');
	await call('connect', { id: 'exit:n1' });
	assert.deepEqual(await states(), { Tailnet: 'on', berlin: 'on', paris: 'off' }, 'connects to the tailnet, too');
	assert.ok(!state().log.some((l) => l.startsWith('login')), 'see the comment in the plugin');
});

test('an exit node does not come back on its own', async () => {
	change({ BackendState: 'Stopped', prefs: { ...state().prefs, LoggedOut: false, ExitNodeID: 'n1' } });
	await call('connect', { id: 'tailnet' });
	assert.equal((await states()).berlin, 'off');
});

test('reports an exit node that is offline', async () => {
	await call('connect', { id: 'tailnet' });
	await assert.rejects(call('connect', { id: 'exit:n2' }), { message: 'paris is offline.' });
	await assert.rejects(call('connect', { id: 'exit:n9' }), /no longer an exit node/);
});

test('waiting for the login can be cancelled', async () => {
	change({ hang: true });
	const connecting = assert.rejects(call('connect', { id: 'tailnet' }), /cancelled/);
	while (!events.includes('https://login.example.test/abc')) await new Promise((r) => setTimeout(r, 20));
	assert.deepEqual(await states(), { Tailnet: 'connecting' });
	await call('disconnect', { id: 'tailnet' });
	await connecting;
	assert.deepEqual(await states(), { Tailnet: 'off' });
});

test('cancelling never leaves an exit node active', async () => {
	await call('connect', { id: 'tailnet' });
	for (let delay = 0; delay < 250; delay += 25) {
		const connecting = call('connect', { id: 'exit:n1' }).catch(() => {});
		await new Promise((r) => setTimeout(r, delay));
		await call('disconnect', { id: 'exit:n1' });
		await connecting;
		assert.equal((await states()).berlin, 'off', `after ${delay} ms`);
	}
});

test('settings', async () => {
	await assert.rejects(call('save', { values: { server: 'hello' } }), /Enter the login server/);
	await call('save', { values: { routes: true, lan: false, server: 'https://hs.example.test/' } });
	assert.deepEqual((await call('settings')).map((f) => f.value), [true, false, false, 'https://hs.example.test']);
	await call('connect', { id: 'tailnet' });
	assert.equal(state().log.at(-1), `up --login-server=https://hs.example.test --operator=${userInfo().username} --accept-routes --accept-dns=false`);
	await assert.rejects(call('save', { values: { server: '' } }), /logged in to another server/);
	await call('save', { values: { routes: false, lan: true, dns: true, server: 'https://hs.example.test' } });
	assert.deepEqual((await call('settings')).map((f) => f.value), [false, true, true, 'https://hs.example.test']);
});

test('notices changes from outside', async () => {
	const noticed = async () => {
		events.length = 0;
		for (let i = 0; i < 100 && !events.length; i++) await new Promise((r) => setTimeout(r, 20));
		return events[0] === 'change';
	};
	assert.deepEqual(await states(), { Tailnet: 'off' });
	change({ BackendState: 'Running' }); // even before the first regular check
	assert.ok(await noticed());
	assert.equal((await states()).Tailnet, 'on');
	change({ BackendState: 'Stopped' });
	assert.ok(await noticed());
	assert.equal((await states()).Tailnet, 'off');
	await new Promise((r) => setTimeout(r, 300));
	events.length = 0;
	await new Promise((r) => setTimeout(r, 300));
	assert.deepEqual(events, [], 'silent while nothing changes');
});
