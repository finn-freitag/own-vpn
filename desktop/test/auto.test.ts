import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { AutoConnect, type Joined } from '../src/auto.ts';
import { Autostart } from '../src/autostart.ts';
import type { Listed } from '../src/switcher.ts';

const HOME: Joined = { path: '/1', id: 'wifi home', name: 'Home' };
const CAFE: Joined = { path: '/2', id: 'wifi cafe', name: 'Café', open: true };

/** A computer with two VPNs that trusts the network at home */
function computer() {
	const log: string[] = [];
	const state = {
		log,
		networks: [HOME] as Joined[],
		portal: false,
		on: '',
		error: '',
		split: null as boolean | null,
		options: { vpn: 'a', trusted: [{ id: HOME.id, name: HOME.name }], keep: false },
		endedByUser: 0,
		/** Happens while it is checked whether the network has a login */
		asked: undefined as (() => Promise<unknown>) | undefined,
		/** Something outside of the app */
		end(byUser: boolean) {
			state.on = '';
			if (byUser) state.endedByUser = Date.now();
			return auto.check();
		},
		join(...networks: Joined[]) {
			state.networks = networks;
			return auto.check();
		},
	};
	const auto = new AutoConnect({
		networks: async () => state.networks,
		portal: async () => {
			await state.asked?.();
			return state.portal;
		},
		list: async () => ['a', 'b'].map((id): Listed => ({ id, name: id.toUpperCase(), role: 'tunnel', kind: 'wireguard', server: '', split: state.split, state: state.on === id ? 'on' : 'off' })),
		connect: async (id) => {
			log.push(`+${id}`);
			if (state.error) throw new Error(state.error);
			state.on = id;
		},
		disconnect: async () => {
			log.push(`-${state.on}`);
			state.on = '';
		},
		options: () => state.options,
		endedByUser: () => state.endedByUser,
		notify: (text) => log.push(text),
	});
	return { state, auto, log };
}

test('connects in a network that is not trusted, and ends that at home', async () => {
	const { state, auto, log } = computer();
	await auto.check();
	assert.deepEqual([log, auto.status], [[], 'trusted']);
	await state.join(CAFE);
	assert.deepEqual([log, auto.status], [['+a'], 'automatic']);
	await state.join();
	await state.join(HOME);
	assert.deepEqual(log, ['+a', '-a']);
});

test('does nothing if it is off or without a network', async () => {
	const { state, auto, log } = computer();
	await state.join();
	state.options.vpn = '';
	await state.join(CAFE);
	assert.deepEqual([log, auto.status], [[], undefined]);
});

test('all networks have to be trusted', async () => {
	const { state, log } = computer();
	await state.join(HOME, CAFE);
	assert.deepEqual(log, ['+a']);
});

test('a network without an identity is never trusted, but it gets a moment to be recognized', async () => {
	const { state, log } = computer();
	state.options.trusted.push({ id: '', name: '' });
	await state.join({ path: '/3', id: '', name: 'Cable', pending: true });
	assert.deepEqual(log, []);
	await state.join({ path: '/3', id: '', name: 'Cable' });
	assert.deepEqual(log, ['+a']);
});

test('leaves the VPNs of the user alone', async () => {
	const { state, auto, log } = computer();
	await auto.hold(async () => (state.on = 'b'), 'connect');
	await state.join(CAFE);
	await state.join(HOME);
	assert.deepEqual([log, state.on], [[], 'b']);
});

test('stays off after the user disconnected, until the next network', async () => {
	const { state, auto, log } = computer();
	await state.join(CAFE);
	await auto.hold(async () => (state.on = ''), 'disconnect');
	await auto.check();
	assert.deepEqual([log, auto.status], [['+a'], 'paused']);
	await state.join({ ...CAFE, path: '/4' });
	assert.deepEqual(log, ['+a', '+a']);
	await state.end(true);
	assert.deepEqual([log, auto.status], [['+a', '+a'], 'paused'], 'also if they used something else');
});

test('connects again if the VPN ends by itself', async () => {
	const { state, log } = computer();
	await state.join(CAFE);
	await state.end(false);
	assert.deepEqual(log, ['+a', '+a']);
});

test('does not interfere while the user changes something', async () => {
	const { state, auto, log } = computer();
	await auto.hold(async () => {
		await state.join(CAFE);
		assert.deepEqual(log, []);
	});
	await auto.check();
	assert.deepEqual(log, ['+a']);
});

test('waits until the user has logged in to the network', async (t) => {
	t.mock.timers.enable({ apis: ['setTimeout'] });
	const { state, auto, log } = computer();
	state.portal = true;
	await state.join(CAFE);
	await auto.check();
	assert.deepEqual([log, auto.status], [['This network wants you to log in first. A connects after that.'], 'portal']);
	state.portal = false;
	t.mock.timers.tick(10_000); // nothing else tells that
	await new Promise(setImmediate);
	assert.deepEqual(log.slice(1), ['+a']);
});

test('a click counts while it waits for an answer about the network', async () => {
	const { state, auto, log } = computer();
	state.asked = () => auto.hold(async () => (state.on = 'b'), 'connect');
	await state.join(CAFE);
	await auto.check();
	assert.deepEqual([log, state.on], [[], 'b']);
});

test('tries again after a failure', async (t) => {
	t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 });
	const { state, auto, log } = computer();
	state.error = 'No answer.';
	await state.join(CAFE);
	await auto.check();
	assert.deepEqual([log, auto.status, auto.error], [['+a'], 'retry', 'No answer.']);
	t.mock.timers.tick(5000);
	await auto.check();
	assert.deepEqual(log, ['+a', '+a', 'A could not connect in this network. No answer.']);
	state.error = '';
	t.mock.timers.tick(15_000);
	await auto.check();
	assert.deepEqual([log.length, state.on], [4, 'a']);
});

test('asks for a password only once', async (t) => {
	t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 });
	const { state, auto, log } = computer();
	state.split = false;
	state.error = 'The login failed.';
	await state.join(CAFE);
	t.mock.timers.tick(100_000);
	await auto.check();
	assert.deepEqual([log, auto.status], [['+a', 'A could not connect in this network. The login failed.'], 'failed']);
});

test('keeps the VPN at home if there is no internet without it', async () => {
	const { state, log } = computer();
	state.options.keep = true;
	await state.join(CAFE);
	await state.join(HOME);
	assert.deepEqual([log, state.on], [['+a'], 'a']);
});

test('changed settings apply at once', async () => {
	const { state, auto, log } = computer();
	await state.join(CAFE);
	await auto.hold(async () => (state.on = ''), 'disconnect');
	state.options.vpn = 'b';
	await auto.restart();
	assert.deepEqual(log, ['+a', '+b']);
});

test('starts with the desktop', async (t) => {
	const folder = await mkdtemp(path.join(tmpdir(), 'own-vpn-'));
	t.after(() => rm(folder, { recursive: true }));
	const file = path.join(folder, 'autostart/own-vpn.desktop');
	const old = new Autostart(folder, ['/old', '--hidden']);
	assert.equal(await old.enabled(), false);
	await old.update();
	assert.equal(await old.enabled(), false, 'an update does not turn it on');
	await old.set(true);
	assert.equal(await old.enabled(), true);

	const moved = new Autostart(folder, ['/opt/Own VPN/$x 5%', '--hidden']);
	await moved.update();
	assert.match(await readFile(file, 'utf8'), /^Exec="\/opt\/Own VPN\/\\\\\$x 5%%" "--hidden"$/m);
	await writeFile(file, `${await readFile(file, 'utf8')}Hidden=true\n`);
	assert.equal(await moved.enabled(), false, 'the desktop turned it off');
	await moved.set(true);
	assert.equal(await moved.enabled(), true);
	await moved.set(false);
	assert.equal(await readFile(file, 'utf8').catch(() => 'gone'), 'gone');
});
