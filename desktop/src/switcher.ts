import type { Connection } from './types.ts';

/** A connection as its source knows it. The label and whether the server is silent are added by the app. */
export type Listed = Omit<Connection, 'label' | 'silent'>;

/** Something that provides connections: NetworkManager or a plugin. */
export interface Source {
	list(): Promise<Listed[]>;
	/** Resolves when connected, rejects with a message for the user if that fails or is cancelled. */
	connect(id: string): Promise<void>;
	/** Resolves when disconnected. Also cancels a connect that is still running. */
	disconnect(id: string): Promise<void>;
	/** Called before the current tunnel ends, for things that need a working network. Never fails. */
	prepare?(id: string): Promise<void>;
	/** Emitted whenever something about the connections may have changed */
	on(event: 'change', listener: () => void): unknown;
	off(event: 'change', listener: () => void): unknown;
}

/** The kill switch */
export interface Guard {
	/** Blocks or opens the normal network, depending on the tunnel that is about to start. Without one, the user disconnected. */
	expect(tunnel?: Listed): Promise<void>;
	/** Whether the normal network is blocked */
	active(): Promise<boolean>;
}

interface Entry {
	source: Source;
	connection: Listed;
}

/** Tunnels share one slot, because only one of them can carry all traffic. Everything else runs independently. */
const TUNNELS = 'tunnels';
const slotOf = ({ id, role }: Listed) => (role === 'tunnel' ? TUNNELS : `connection ${id}`);

/** Connects and disconnects the connections of all sources, so that at most one tunnel is active. */
export class Switcher {
	private sources: Source[] = [];
	private changed: () => void;
	private operations = 0;
	/** Number of the latest connect or disconnect per slot, older ones give up when a newer one starts. */
	private latest = new Map<string, number>();
	/** Connections being started, their source may not report them as active yet. */
	private starting = new Set<Entry>();
	/** Connections being stopped, their source may still report them as connected. */
	private stopping = new Map<string, Promise<void>>();
	private guard?: Guard;

	/** Calls the listener whenever something about the connections may have changed. */
	constructor(sources: Source[], changed = () => {}, guard?: Guard) {
		this.changed = changed;
		this.guard = guard;
		sources.forEach((source) => this.add(source));
	}

	add(source: Source): void {
		this.sources.push(source);
		source.on('change', this.changed);
	}

	remove(source: Source): void {
		this.sources = this.sources.filter((s) => s !== source);
		source.off('change', this.changed);
	}

	async list(): Promise<Listed[]> {
		return (await this.entries()).map((e) => e.connection);
	}

	private async entries(): Promise<Entry[]> {
		const lists = await Promise.all(
			this.sources.map(async (source) => (await source.list()).map((connection) => ({ source, connection }))),
		);
		return lists.flat();
	}

	private async find(id: string): Promise<Entry> {
		const entry = (await this.entries()).find((e) => e.connection.id === id);
		if (!entry) throw new Error('This connection no longer exists.');
		return entry;
	}

	private async active(slot: string): Promise<Entry[]> {
		const starting = new Set([...this.starting].map((e) => e.connection.id));
		const stopping = new Set(this.stopping.keys());
		const entries = (await this.entries()).filter((e) => slotOf(e.connection) === slot);
		for (const { connection } of entries) {
			if (stopping.has(connection.id)) connection.state = 'disconnecting';
			else if (starting.has(connection.id)) connection.state = 'connecting';
		}
		return entries.filter((e) => e.connection.state !== 'off');
	}

	private async activeNetworks(): Promise<Entry[]> {
		const networks = (await this.entries()).filter((e) => e.connection.role === 'network');
		return (await Promise.all(networks.map((e) => this.active(slotOf(e.connection))))).flat();
	}

	private async start(entry: Entry): Promise<void> {
		this.starting.add(entry);
		try {
			await entry.source.connect(entry.connection.id);
		} finally {
			this.starting.delete(entry);
		}
	}

	private async stop(entries: Entry[]): Promise<void> {
		await Promise.all(
			entries.map(({ source, connection: { id } }) => {
				const running = this.stopping.get(id) ?? source.disconnect(id).finally(() => this.stopping.delete(id));
				this.stopping.set(id, running);
				return running;
			}),
		);
	}

	/**
	 * Connects, after disconnecting everything that can not run next to it: the current tunnel if this is one,
	 * and all networks if it is exclusive. If connecting fails, they are restored.
	 * "again" also restarts a connection that is on, so that changed settings apply.
	 */
	async connect(id: string, again = false): Promise<void> {
		const operation = ++this.operations; // before the first await, so that the last click wins
		const target = await this.find(id);
		const slot = slotOf(target.connection);
		const outdated = () => this.latest.get(slot)! > operation;
		this.register(slot, operation);
		if (outdated()) return;

		const previous = await this.active(slot);
		if (target.connection.role === 'network') {
			const tunnel = (await this.active(TUNNELS)).find((e) => e.connection.exclusive);
			if (tunnel) throw new Error(`Disconnect ${tunnel.connection.name} first, it does not allow other networks next to it.`);
		}
		const networks = target.connection.exclusive ? await this.activeNetworks() : [];
		if (outdated()) return;
		if (previous.length === 1 && previous[0]!.connection.id === id && previous[0]!.connection.state === 'on' && !again) return;
		await target.source.prepare?.(id);
		if (outdated()) return;
		const guard = target.connection.role === 'tunnel' ? this.guard : undefined;
		const blocked = await guard?.active();
		if (outdated()) return;
		await guard?.expect(target.connection);
		if (outdated()) return;
		networks.forEach((e) => this.register(slotOf(e.connection), operation));
		await this.stop([...previous, ...networks]);
		if (outdated()) return;
		try {
			await this.start(target);
		} catch (error) {
			if (outdated()) return;
			let restored = '';
			const before = previous.filter((e) => e.connection.id !== id && e.connection.state === 'on');
			// Someone who was protected stays protected, until they disconnect themselves.
			if (!before.length && !previous.length && !blocked) await guard?.expect();
			for (const { connection } of before) {
				try {
					const old = await this.find(connection.id);
					if (outdated()) return;
					await guard?.expect(old.connection);
					if (outdated()) return;
					await this.start(old);
					restored = ` You are connected to ${old.connection.name} again.`;
				} catch {
					restored = ' The previous VPN could not be restored, you are not connected to a VPN.';
				}
				if (outdated()) return;
			}
			for (const { connection } of networks) {
				if (connection.state !== 'on' || this.latest.get(slotOf(connection))! > operation) continue;
				try {
					await this.start(await this.find(connection.id));
				} catch {
					restored += ` ${connection.name} could not be connected again.`;
				}
			}
			throw new Error((error as Error).message + restored);
		}
	}

	/** Disconnects a connection, or cancels connecting to it. Without an id, that is the current tunnel. */
	async disconnect(id?: string): Promise<void> {
		const operation = ++this.operations;
		const slot = id === undefined ? TUNNELS : slotOf((await this.find(id)).connection);
		this.register(slot, operation);
		const active = await this.active(slot);
		if (this.latest.get(slot)! > operation) return;
		await this.stop(active);
		if (slot === TUNNELS && this.latest.get(slot)! <= operation) await this.guard?.expect();
	}

	private register(slot: string, operation: number): void {
		this.latest.set(slot, Math.max(operation, this.latest.get(slot) ?? 0));
	}
}
