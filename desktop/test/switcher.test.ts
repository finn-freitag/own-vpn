import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { Switcher, type Listed, type Source } from '../src/switcher.ts';
import type { Role, State } from '../src/types.ts';

const tick = (ms = 1) => new Promise((resolve) => setTimeout(resolve, ms));

/** Connections that take a moment to start, and that can be told to fail or to hang. */
class Fake extends EventEmitter<{ change: [] }> implements Source {
	states = new Map<string, State>();
	roles = new Map<string, Role>();
	failing = new Set<string>();
	hanging = new Set<string>();
	/** Like NetworkManager, which reports a new connection only after a moment */
	invisible = false;
	exclusive = false;
	log: string[] = [];
	private cancelled = new Set<string>();

	constructor(ids: string[], role: Role = 'tunnel') {
		super();
		for (const id of ids) {
			this.states.set(id, 'off');
			this.roles.set(id, role);
		}
	}

	async list(): Promise<Listed[]> {
		await tick();
		return [...this.states].map(([id, state]) => ({
			id, state, name: id.toUpperCase(), role: this.roles.get(id)!, kind: 'fake', server: '', split: null, exclusive: this.exclusive,
		}));
	}

	async connect(id: string): Promise<void> {
		this.log.push(`+${id}`);
		this.cancelled.delete(id);
		if (!this.invisible) this.states.set(id, 'connecting');
		do {
			await tick(3);
			if (this.cancelled.has(id)) throw new Error('Cancelled.');
		} while (this.hanging.has(id));
		if (this.failing.has(id)) {
			this.states.set(id, 'off');
			throw new Error('Wrong password.');
		}
		this.states.set(id, 'on');
	}

	async disconnect(id: string): Promise<void> {
		this.log.push(`-${id}`);
		this.cancelled.add(id);
		await tick(4);
		this.states.set(id, 'off');
	}


	active(): string[] {
		return [...this.states].filter(([, state]) => state !== 'off').map(([id]) => id);
	}
}

test('switches between tunnels, also of different sources', async () => {
	const a = new Fake(['a']);
	const b = new Fake(['b']);
	const switcher = new Switcher([a, b]);
	await switcher.connect('a');
	assert.deepEqual([a.active(), b.active()], [['a'], []]);
	await switcher.connect('b');
	assert.deepEqual([a.active(), b.active()], [[], ['b']]);
	await switcher.disconnect();
	assert.deepEqual([a.active(), b.active()], [[], []]);
});

test('does nothing if already connected', async () => {
	const source = new Fake(['a']);
	const switcher = new Switcher([source]);
	await switcher.connect('a');
	await switcher.connect('a');
	assert.deepEqual(source.log, ['+a']);
});

test('restores the previous tunnel if the new one fails, also across sources', async () => {
	const a = new Fake(['a']);
	const b = new Fake(['b']);
	b.failing.add('b');
	const switcher = new Switcher([a, b]);
	await switcher.connect('a');
	await assert.rejects(switcher.connect('b'), { message: 'Wrong password. You are connected to A again.' });
	assert.deepEqual([a.active(), b.active()], [['a'], []]);
});

test('says so if the previous tunnel cannot be restored', async () => {
	const source = new Fake(['a', 'b']);
	const switcher = new Switcher([source]);
	await switcher.connect('a');
	source.failing.add('a').add('b');
	await assert.rejects(switcher.connect('b'), /Wrong password\. The previous VPN could not be restored/);
	assert.deepEqual(source.active(), []);
});

test('without a previous tunnel, only the error is reported', async () => {
	const source = new Fake(['a']);
	source.failing.add('a');
	await assert.rejects(new Switcher([source]).connect('a'), { message: 'Wrong password.' });
	await assert.rejects(new Switcher([source]).connect('x'), { message: 'This connection no longer exists.' });
});

test('the last of several fast clicks wins, without errors for the others', async () => {
	// Different delays let the clicks meet each other in every phase of connecting.
	for (const invisible of [false, true]) {
		for (let delay = 0; delay <= 16; delay++) {
			const source = new Fake(['a', 'b', 'c']);
			source.invisible = invisible;
			const switcher = new Switcher([source]);
			await switcher.connect('c');
			source.failing.add('b');
			const clicks = [switcher.connect('a')];
			for (const id of ['b', 'a', 'c']) {
				if (delay) await tick(delay);
				clicks.push(switcher.connect(id).catch((error) => assert.equal(delay > 3 && id === 'b', true, String(error))));
			}
			await Promise.all(clicks);
			assert.deepEqual(source.active(), ['c'], `delay ${delay}, invisible ${invisible}`);
		}
	}
});

test('disconnecting cancels a running connect', async () => {
	for (const invisible of [false, true]) {
		for (const delay of [0, 2, 8]) {
			const source = new Fake(['a']);
			source.invisible = invisible;
			source.hanging.add('a');
			const switcher = new Switcher([source]);
			const connecting = switcher.connect('a');
			if (delay) await tick(delay);
			await switcher.disconnect();
			await connecting;
			assert.deepEqual(source.active(), []);
		}
	}
});

test('networks run next to a tunnel and to each other', async () => {
	const tunnels = new Fake(['a', 'b']);
	const networks = new Fake(['m', 'n'], 'network');
	const switcher = new Switcher([tunnels, networks]);
	await Promise.all([switcher.connect('a'), switcher.connect('m'), switcher.connect('n')]);
	await switcher.connect('b');
	assert.deepEqual([tunnels.active(), networks.active()], [['b'], ['m', 'n']]);
	await switcher.disconnect('m');
	assert.deepEqual([tunnels.active(), networks.active()], [['b'], ['n']]);
	await switcher.disconnect();
	assert.deepEqual([tunnels.active(), networks.active()], [[], ['n']]);
});

test('sources can be added and removed', async () => {
	const [a, b] = [new Fake(['a']), new Fake(['b'])];
	let changes = 0;
	const switcher = new Switcher([a], () => changes++);
	switcher.add(b);
	for (const source of [a, b]) source.emit('change');
	assert.equal(changes, 2);
	assert.deepEqual((await switcher.list()).map((c) => c.id), ['a', 'b']);
	switcher.remove(b);
	b.emit('change');
	assert.equal(changes, 2);
	assert.deepEqual((await switcher.list()).map((c) => c.id), ['a']);
});

test('an exclusive tunnel does not allow networks next to it', async () => {
	const tunnel = new Fake(['t']);
	tunnel.exclusive = true;
	const other = new Fake(['o']);
	const networks = new Fake(['n', 'm'], 'network');
	const filter = new Fake(['f'], 'filter');
	const switcher = new Switcher([tunnel, other, networks, filter]);
	await switcher.connect('n');
	await switcher.connect('f');
	await switcher.connect('t');
	assert.deepEqual([tunnel.active(), networks.active(), filter.active()], [['t'], [], ['f']]);
	await assert.rejects(switcher.connect('n'), { message: 'Disconnect T first, it does not allow other networks next to it.' });
	await switcher.connect('o');
	await switcher.connect('n');
	assert.deepEqual([other.active(), networks.active()], [['o'], ['n']]);

	tunnel.failing.add('t');
	await assert.rejects(switcher.connect('t'), { message: 'Wrong password. You are connected to O again.' });
	assert.deepEqual([other.active(), networks.active()], [['o'], ['n']], 'networks are restored, too');

	networks.hanging.add('m');
	const waiting = switcher.connect('m').catch(() => {});
	await tick(2);
	tunnel.failing.clear();
	await switcher.connect('t');
	await waiting;
	assert.deepEqual([tunnel.active(), networks.active()], [['t'], []], 'also stops networks that are still connecting');
});

/** A kill switch that writes down what it does, next to what the connections do */
function guarded(source: Fake) {
	let blocked = false;
	const guard = {
		async expect(tunnel?: Listed) {
			await tick();
			blocked = !!tunnel && tunnel.name !== 'OTHER';
			source.log.push(blocked ? 'block' : 'open');
		},
		active: async () => blocked,
		end: () => (blocked = false),
	};
	return { guard, switcher: new Switcher([source], () => {}, guard) };
}

test('the kill switch blocks before the current tunnel ends, until the user disconnects', async () => {
	const source = new Fake(['a', 'b']);
	const { switcher } = guarded(source);
	await switcher.connect('a');
	await switcher.connect('b');
	await switcher.disconnect();
	assert.deepEqual(source.log, ['block', '+a', 'block', '-a', '+b', '-b', 'open']);
});

test('the kill switch opens again if the first connection fails, but not for someone who was protected', async () => {
	const source = new Fake(['a', 'b']);
	source.failing.add('b');
	const { switcher, guard } = guarded(source);
	await assert.rejects(switcher.connect('b'), /Wrong password/);
	assert.equal(await guard.active(), false);

	await switcher.connect('a');
	await assert.rejects(switcher.connect('b'), /connected to A again/);
	assert.equal(await guard.active(), true);

	source.states.set('a', 'off'); // it failed
	await assert.rejects(switcher.connect('b'), /Wrong password/);
	assert.equal(await guard.active(), true, 'still blocked');
	await switcher.disconnect();
	assert.equal(await guard.active(), false);
});

test('the kill switch opens for tunnels that it does not support, and ignores networks', async () => {
	const source = new Fake(['a', 'other', 'network']);
	source.roles.set('network', 'network');
	const { switcher } = guarded(source);
	await switcher.connect('network');
	await switcher.connect('other');
	await switcher.connect('a');
	await switcher.disconnect('network');
	assert.deepEqual(source.log, ['+network', 'open', '+other', 'block', '-other', '+a', '-network']);
});

test('a connection can start again, so that changed settings apply', async () => {
	const source = new Fake(['a']);
	const switcher = new Switcher([source]);
	await switcher.connect('a');
	await switcher.connect('a');
	await switcher.connect('a', true);
	assert.deepEqual(source.log, ['+a', '-a', '+a']);
});
