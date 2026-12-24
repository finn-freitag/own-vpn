import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, afterEach, test } from 'node:test';
import { Plugin, Plugins } from '../src/plugins.ts';

const temp = mkdtempSync(path.join(tmpdir(), 'own-vpn-plugins-'));
after(() => rmSync(temp, { recursive: true, force: true }));
let counter = 0;

/** A plugin with two connections. "handle" may override answers. */
const SCRIPT = `
import { createInterface } from 'node:readline';
import { writeFileSync } from 'node:fs';
const state = { a: 'off', n: 'off' };
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const handlers = {
	list: () => ({ connections: [
		{ id: 'a', name: 'A', role: 'tunnel', state: state.a, server: 'host' },
		{ id: 'n', name: 'N', role: 'network', state: state.n },
		{ id: 'broken', role: 'tunnel', state: 'off' }, 'nonsense', null,
	] }),
	connect: ({ id }) => { state[id] = 'on'; send({ event: 'change' }); send({ event: 'open', url: 'https://example.test/' }); send({ event: 'open', url: 'file:///etc/passwd' }); },
	disconnect: ({ id }) => { state[id] = 'off'; },
	settings: () => [{ name: 'x', label: 'X', type: 'text', value: '1' }, { name: 'evil', type: 'html' }],
	save: ({ values }) => writeFileSync(process.env.OWN_VPN_DATA + '/saved', JSON.stringify(values)),
	...EXTRA
};
createInterface({ input: process.stdin }).on('line', async (line) => {
	const { id, method, params } = JSON.parse(line);
	try { send({ id, result: await handlers[method](params) }); } catch (e) { send({ id, error: e.message }); }
}).on('close', () => process.exit());
`;

function pack(extra = '{}', manifest: object = {}, id = 'demo'): string {
	const folder = path.join(temp, `source${++counter}`);
	mkdirSync(path.join(folder, id), { recursive: true });
	writeFileSync(path.join(folder, id, 'plugin.mjs'), SCRIPT.replace('EXTRA', `(${extra})`));
	writeFileSync(path.join(folder, id, 'plugin.json'), JSON.stringify({ api: 1, id, name: 'Demo', version: '1.0', description: 'Test', run: 'plugin.mjs', ...manifest }));
	const archive = path.join(folder, 'plugin.tar.gz');
	execFileSync('tar', ['-czf', archive, '-C', folder, id]);
	return archive;
}

const started: Plugins[] = [];
function open(home = path.join(temp, `home${++counter}`)): Plugins {
	const plugins = new Plugins(home);
	started.push(plugins);
	return plugins;
}
// A process that is still running would keep a failed test from ending.
afterEach(() => Promise.all(started.splice(0).map((p) => p.stop())));
const yes = async () => true;
const nothing = () => {};

test('installs, runs, restarts and removes a plugin', async () => {
	const home = path.join(temp, 'home');
	const plugins = open(home);
	const plugin = (await plugins.install(pack(), yes, nothing))!;
	const events: string[] = [];
	plugin.on('change', () => events.push('change')).on('open', (url) => events.push(url));

	assert.deepEqual((await plugin.list()).map((c) => [c.id, c.name, c.role, c.state, c.kind, c.server]), [
		['demo:a', 'A', 'tunnel', 'off', 'Demo', 'host'],
		['demo:n', 'N', 'network', 'off', 'Demo', ''],
	]);
	await plugin.connect('demo:a');
	assert.equal((await plugin.list())[0]!.state, 'on');
	assert.deepEqual(events, ['change', 'https://example.test/'], 'only web pages are opened');
	assert.deepEqual((await plugin.settings()).map((f) => f.name), ['x']);
	await plugin.save({ x: '2' });
	assert.equal(readFileSync(path.join(home, 'plugin-data/demo/saved'), 'utf8'), '{"x":"2"}');
	await plugins.stop();

	const later = open(home);
	await later.load();
	assert.deepEqual(later.installed.map((p) => p.info.name), ['Demo']);
	assert.equal((await later.installed[0]!.list()).length, 2);
	await later.remove('demo');
	assert.deepEqual([readdirSync(path.join(home, 'plugins')), existsSync(path.join(home, 'plugin-data/demo'))], [[], false]);
});

test('replaces an installed version and keeps its data', async () => {
	const plugins = open();
	const first = (await plugins.install(pack(), yes, nothing))!;
	await first.save({ x: 1 });
	const replaced: Plugin[] = [];
	const second = (await plugins.install(pack('{ settings: () => [] }', { version: '2.0' }), yes, (old) => replaced.push(old)))!;
	assert.deepEqual(replaced, [first]);
	assert.deepEqual(plugins.installed.map((p) => p.info.version), ['2.0']);
	assert.deepEqual(await second.settings(), []);
});

test('runs nothing without confirmation and rejects broken files', async () => {
	const plugins = open();
	assert.equal(await plugins.install(pack(), async (m) => m.name !== 'Demo', nothing), null);
	const file = path.join(temp, 'text');
	writeFileSync(file, 'hello');
	await assert.rejects(plugins.install(file, yes, nothing), /not a plugin/);
	await assert.rejects(plugins.install(pack('{}', { api: 2 }), yes, nothing), /another version/);
	await assert.rejects(plugins.install(pack('{}', { id: '../evil' }), yes, nothing), /incomplete/);
	await assert.rejects(plugins.install(pack('{}', { run: '../../bin/sh' }), yes, nothing), /no program/);
	await assert.rejects(plugins.install(pack('{}', { run: 'missing' }), yes, nothing), /missing/);
	assert.deepEqual(plugins.installed, []);
	await plugins.load();
	assert.deepEqual(plugins.installed, [], 'no leftovers');
});

test('plugins learn about the DNS servers of active connections of others', async () => {
	const plugins = open();
	const provider = (await plugins.install(pack(`{ list: () => ({ connections: [
		{ id: 'on', name: 'On', role: 'network', state: 'on', dns: { domains: ['corp.test'], servers: ['10.0.0.1'] } },
		{ id: 'off', name: 'Off', role: 'network', state: 'off', dns: { domains: ['x.test'], servers: ['10.0.0.2'] } },
	] }) }`), yes, nothing))!;
	const filter = (await plugins.install(pack(`{ list: ({ dns }) => ({ connections: [
		{ id: 'f', name: 'F', role: 'filter', state: 'on', server: JSON.stringify(dns) },
	] }) }`, {}, 'filter'), yes, nothing))!;
	const share = async () => plugins.shareDns([...(await provider.list()), ...(await filter.list())]);
	assert.equal(await share(), true);
	assert.equal(await share(), false, 'only once');
	assert.equal((await filter.list())[0]!.server, '[{"domains":["corp.test"],"servers":["10.0.0.1"]}]');
	assert.deepEqual(provider.dns, [], 'not its own');
});

test('reports errors and problems of a plugin', async () => {
	const plugins = open();
	const plugin = (await plugins.install(pack(`{
		connect() { throw new Error('Wrong password.'); },
		list: () => ({ problem: 'Not set up.', command: 'sudo fix' }),
	}`), yes, nothing))!;
	await assert.rejects(plugin.connect('demo:a'), { message: 'Wrong password.' });
	assert.deepEqual(await plugin.list(), []);
	assert.deepEqual([plugin.info.problem, plugin.info.command], ['Not set up.', 'sudo fix']);
});

test('survives plugins that crash, hang or cannot start', async () => {
	const { restartDelay, timeout } = Plugin;
	Object.assign(Plugin, { restartDelay: 200, timeout: 300 });
	const plugins = open();
	const plugin = (await plugins.install(pack(`{ connect: () => process.exit(1), settings: () => new Promise(() => {}) }`), yes, nothing))!;
	assert.equal((await plugin.list()).length, 2);
	await assert.rejects(plugin.settings(), /does not answer/);
	await assert.rejects(plugin.connect('demo:a'), /stopped unexpectedly/);
	assert.deepEqual(await plugin.list(), []);
	assert.match(plugin.info.problem!, /stopped unexpectedly/);
	await new Promise((resolve) => plugin.once('change', () => resolve(null)));
	assert.equal((await plugin.list()).length, 2, 'it is started again');
	assert.equal(plugin.info.problem, undefined);

	const archive = pack('{}', { run: 'program' }, 'other');
	const folder = path.join(path.dirname(archive), 'other');
	writeFileSync(path.join(folder, 'program'), '#!/does/not/exist\n');
	chmodSync(path.join(folder, 'program'), 0o755);
	execFileSync('tar', ['-czf', archive, '-C', path.dirname(folder), 'other']);
	const broken = (await plugins.install(archive, yes, nothing))!;
	assert.deepEqual(await broken.list(), []);
	assert.match(broken.info.problem!, /stopped unexpectedly/);
	Object.assign(Plugin, { restartDelay, timeout });
});
