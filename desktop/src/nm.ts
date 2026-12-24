import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import { isIPv4, isIPv6 } from 'node:net';
import { userInfo } from 'node:os';
import { promisify } from 'node:util';
import { Message, MessageType, systemBus, Variant, type MessageBus } from '@jellybrick/dbus-next';
import type { Changes, Connection, OpenConnect, State } from './types.ts';
import { parseWireGuard, routesAll, type WireGuardConfig } from './wireguard.ts';

const NM = 'org.freedesktop.NetworkManager';
const ROOT = '/org/freedesktop/NetworkManager';
const SETTINGS = `${ROOT}/Settings`;
const ACTIVE = `${NM}.Connection.Active`;
const PROFILE = `${NM}.Settings.Connection`;

// Values of NMActiveConnectionState
const ACTIVATING = 1;
const ACTIVATED = 2;
const DEACTIVATING = 3;
const DEACTIVATED = 4;
const STATES: Record<number, State> = { [ACTIVATING]: 'connecting', [ACTIVATED]: 'on', [DEACTIVATING]: 'disconnecting' };

// Values of NMActiveConnectionStateReason
const REASONS: Record<number, string> = {
	2: 'The connection was cancelled.',
	3: 'The network connection was lost.',
	5: 'The server sent an invalid network configuration.',
	6: 'The server did not answer in time.',
	7: 'The VPN service did not start in time.',
	8: 'The VPN service could not be started.',
	9: 'The login was cancelled, or your desktop could not ask for the password.',
	10: 'The login failed. Check your user name and password.',
};

type Settings = Record<string, Record<string, Variant<any>>>;

interface Active {
	path: string;
	uuid: string;
	state: number;
}

interface Profile extends Omit<Connection, 'label'> {
	path: string;
	interfaceName?: string;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const run = promisify(execFile);

async function nmcli(...args: string[]): Promise<string> {
	try {
		return (await run('nmcli', args, { env: { ...process.env, LC_ALL: 'C' } })).stdout;
	} catch (error) {
		const { stderr, message } = error as Error & { stderr?: string };
		throw new Error(stderr?.trim().replace(/^Error: /, '') || message);
	}
}

/**
 * Talks to NetworkManager, which stores and runs the VPN connections.
 * Emits "change" whenever something about them may have changed.
 */
export class NetworkManager extends EventEmitter<{ change: [] }> {
	private bus: MessageBus;
	private reasons = new Map<string, number>();
	/** Number of the latest connect or disconnect, older ones give up when a newer one starts. */
	private operation = 0;
	/** The latest request to start a connection, it must be visible before the next operation looks for active ones. */
	private activation: Promise<unknown> = Promise.resolve();

	constructor() {
		super();
		this.bus = systemBus();
		this.bus.on('error', (error: Error) => console.error('D-Bus:', error.message));
		this.bus.on('message', (message: Message) => this.onMessage(message));
	}

	async start(): Promise<void> {
		for (const rule of [
			`type='signal',sender='${NM}',path_namespace='${ROOT}'`,
			`type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='${NM}'`,
		]) {
			await this.call('/org/freedesktop/DBus', 'org.freedesktop.DBus', 'AddMatch', 's', [rule], 'org.freedesktop.DBus');
		}
	}

	stop(): void {
		this.bus.disconnect();
	}

	private onMessage(message: Message): void {
		if (message.type !== MessageType.SIGNAL) return;
		if (message.interface === ACTIVE && message.member === 'StateChanged') {
			this.reasons.set(message.path!, message.body[1] as number);
		}
		const relevant =
			message.member === 'NameOwnerChanged' ||
			message.interface === ACTIVE ||
			message.path?.startsWith(SETTINGS) ||
			(message.path === ROOT && message.member === 'PropertiesChanged') ||
			message.path?.startsWith(`${ROOT}/ActiveConnection`);
		if (relevant) this.emit('change');
	}

	private async call(path: string, iface: string, member: string, signature = '', body: unknown[] = [], destination = NM): Promise<any> {
		const reply = await this.bus.call(new Message({ destination, path, interface: iface, member, signature, body }));
		return reply?.body[0];
	}

	private async property<T>(path: string, iface: string, name: string): Promise<T> {
		return (await this.call(path, 'org.freedesktop.DBus.Properties', 'Get', 'ss', [iface, name])).value;
	}

	private async active(): Promise<Active[]> {
		const paths = await this.property<string[]>(ROOT, NM, 'ActiveConnections');
		const all = await Promise.all(
			paths.map(async (path) => {
				try {
					const [uuid, type, state] = await Promise.all([
						this.property<string>(path, ACTIVE, 'Uuid'),
						this.property<string>(path, ACTIVE, 'Type'),
						this.property<number>(path, ACTIVE, 'State'),
					]);
					return type === 'vpn' || type === 'wireguard' ? { path, uuid, state } : null;
				} catch {
					return null; // it ended in the meantime
				}
			}),
		);
		return all.filter((a) => a !== null);
	}

	async list(): Promise<Profile[]> {
		const [paths, active] = await Promise.all([
			this.call(SETTINGS, `${NM}.Settings`, 'ListConnections') as Promise<string[]>,
			this.active(),
		]);
		const all = await Promise.all(
			paths.map(async (path) => {
				try {
					return toProfile(path, await this.call(path, PROFILE, 'GetSettings'), active);
				} catch {
					return null; // deleted in the meantime, or it belongs to another user
				}
			}),
		);
		return all.filter((p) => p !== null).sort((a, b) => a.name.localeCompare(b.name));
	}

	private async find(uuid: string): Promise<Profile> {
		const profile = (await this.list()).find((p) => p.uuid === uuid);
		if (!profile) throw new Error('This connection no longer exists.');
		return profile;
	}

	/** Disconnects the current VPN and connects to another one. If that fails, the previous one is restored. */
	async connect(uuid: string): Promise<void> {
		const operation = ++this.operation;
		const target = await this.find(uuid);
		await this.activation.catch(() => {});
		const previous = await this.active();
		if (previous.some((a) => a.uuid === uuid && a.state === ACTIVATED) && previous.length === 1) return;

		await this.deactivate(previous);
		if (operation !== this.operation) return;
		try {
			await this.activate(target);
		} catch (error) {
			if (operation !== this.operation) return;
			let restored = '';
			for (const { uuid: old, state } of previous) {
				if (old === uuid || state !== ACTIVATED) continue;
				try {
					const profile = await this.find(old);
					if (operation !== this.operation) return;
					await this.activate(profile);
					restored = ` You are connected to ${profile.name} again.`;
				} catch {
					restored = ' The previous VPN could not be restored, you are not connected to a VPN.';
				}
			}
			throw new Error((error as Error).message + restored);
		}
	}

	async disconnect(): Promise<void> {
		this.operation++;
		await this.activation.catch(() => {});
		await this.deactivate(await this.active());
	}

	private async activate(profile: Profile): Promise<void> {
		let path: string;
		try {
			this.activation = this.call(ROOT, NM, 'ActivateConnection', 'ooo', [profile.path, '/', '/']);
			path = (await this.activation) as string;
		} catch (error) {
			const { message } = error as Error;
			if (/plugin|service.*not (installed|available)/i.test(message) && profile.kind !== 'wireguard') {
				throw new Error(`Support for ${profile.kind} is missing. Install the NetworkManager plugin for ${profile.kind}.`);
			}
			throw new Error(message);
		}
		// No time limit here: the user may still be entering a password, and NetworkManager has its own limits.
		let state: number;
		while ((state = await this.stateOf(path)) < ACTIVATED) await sleep(150);
		if (state !== ACTIVATED) {
			await sleep(50); // the signal with the reason may still be on its way
			throw new Error(REASONS[this.reasons.get(path) ?? 0] ?? 'The connection failed.');
		}
	}

	private async deactivate(connections: Active[]): Promise<void> {
		for (const { path } of connections) {
			await this.call(ROOT, NM, 'DeactivateConnection', 'o', [path]).catch(async (error: Error) => {
				if ((await this.stateOf(path)) !== DEACTIVATED) throw error;
			});
		}
		const end = Date.now() + 15_000;
		for (const { path } of connections) {
			while ((await this.stateOf(path)) !== DEACTIVATED) {
				if (Date.now() > end) throw new Error('The current VPN could not be disconnected.');
				await sleep(100);
			}
		}
	}

	private async stateOf(activePath: string): Promise<number> {
		try {
			return await this.property<number>(activePath, ACTIVE, 'State');
		} catch {
			return DEACTIVATED; // NetworkManager removes ended connections
		}
	}

	/** Adds a WireGuard configuration and returns warnings for the user. */
	async addWireGuard(name: string, text: string): Promise<{ uuid: string; warnings: string[] }> {
		const config = parseWireGuard(text);
		const used = new Set((await this.list()).map((p) => p.interfaceName));
		const uuid = await this.add(name, 'wireguard', wireGuardSettings(config), interfaceName(name, used));
		return { uuid, warnings: config.warnings };
	}

	async addOpenVpn(name: string, path: string): Promise<string> {
		const output = await nmcli('connection', 'import', 'type', 'openvpn', 'file', path);
		const uuid = /\(([0-9a-f-]{36})\)/.exec(output)?.[1];
		if (!uuid) throw new Error('The file could not be imported.');
		await nmcli('connection', 'modify', uuid, 'connection.id', name);
		return uuid;
	}

	addOpenConnect({ name, server, protocol }: OpenConnect): Promise<string> {
		return this.add(name, 'vpn', {
			vpn: {
				'service-type': new Variant('s', `${NM}.openconnect`),
				data: new Variant('a{ss}', {
					gateway: server,
					protocol,
					// 2 = do not save. These are created anew at every login.
					'cookie-flags': '2',
					'gateway-flags': '2',
					'gwcert-flags': '2',
				}),
			},
			ipv4: { method: new Variant('s', 'auto') },
			ipv6: { method: new Variant('s', 'auto') },
		});
	}

	private async add(name: string, type: string, settings: Settings, iface?: string): Promise<string> {
		const uuid = randomUUID();
		await this.call(SETTINGS, `${NM}.Settings`, 'AddConnection', 'a{sa{sv}}', [
			{
				...settings,
				connection: {
					id: new Variant('s', name),
					uuid: new Variant('s', uuid),
					type: new Variant('s', type),
					// NetworkManager would otherwise connect right after adding a WireGuard connection.
					autoconnect: new Variant('b', false),
					// Only for this user. VPN plugins like OpenConnect refuse such private connections.
					...(type === 'wireguard' && { permissions: new Variant('as', [`user:${userInfo().username}:`]) }),
					...(iface && { 'interface-name': new Variant('s', iface) }),
				},
			},
		]);
		return uuid;
	}

	/** Uses nmcli because it keeps the stored secrets, a plain D-Bus update would erase them. */
	async change(uuid: string, { name, split, server, protocol }: Changes): Promise<void> {
		const { kind } = await this.find(uuid);
		const args = ['connection.id', name];
		if (kind !== 'wireguard' && split !== undefined) {
			const value = split ? 'yes' : 'no';
			args.push('ipv4.never-default', value, 'ipv6.never-default', value);
		}
		if (kind === 'openconnect') {
			if (server) args.push('+vpn.data', `gateway=${server}`);
			if (protocol) args.push('+vpn.data', `protocol=${protocol}`);
		}
		await nmcli('connection', 'modify', uuid, ...args);
	}

	async remove(uuid: string): Promise<void> {
		await this.call((await this.find(uuid)).path, PROFILE, 'Delete');
	}
}

function toProfile(path: string, settings: Settings, active: Active[]): Profile | null {
	const get = (section: string, key: string) => settings[section]?.[key]?.value;
	const type = get('connection', 'type');
	if (type !== 'vpn' && type !== 'wireguard') return null;

	const uuid: string = get('connection', 'uuid');
	const base = {
		path,
		uuid,
		name: get('connection', 'id') as string,
		state: STATES[active.find((a) => a.uuid === uuid)?.state ?? 0] ?? 'off',
	};
	if (type === 'wireguard') {
		const peers: Record<string, Variant<any>>[] = get('wireguard', 'peers') ?? [];
		return {
			...base,
			kind: 'wireguard',
			server: peers.map((p) => p.endpoint?.value).find(Boolean)?.replace(/:\d+$/, '') ?? '',
			split: null,
			interfaceName: get('connection', 'interface-name'),
		};
	}
	const data: Record<string, string> = get('vpn', 'data') ?? {};
	const kind = String(get('vpn', 'service-type')).split('.').pop()!;
	return {
		...base,
		kind,
		server: data.gateway ?? data.remote ?? data.address ?? data.right ?? '',
		split: get('ipv4', 'never-default') ?? false,
		...(kind === 'openconnect' && { protocol: data.protocol ?? 'anyconnect' }),
	};
}

/** Linux allows 15 characters. */
function interfaceName(name: string, used: Set<string | undefined>): string {
	const base = `wg-${name.toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 9) || 'vpn'}`;
	let result = base;
	for (let i = 2; used.has(result); i++) result = base + i;
	return result;
}

export function wireGuardSettings(config: WireGuardConfig): Settings {
	const peers = config.peers.map((p) => ({
		'public-key': new Variant('s', p.publicKey),
		'allowed-ips': new Variant('as', p.allowedIps),
		...(p.presharedKey && {
			'preshared-key': new Variant('s', p.presharedKey),
			'preshared-key-flags': new Variant('u', 0),
		}),
		...(p.endpoint && { endpoint: new Variant('s', p.endpoint) }),
		...(p.keepalive && { 'persistent-keepalive': new Variant('u', p.keepalive) }),
	}));

	const ip = (version: 4 | 6): Record<string, Variant> => {
		const matches = version === 4 ? isIPv4 : isIPv6;
		const addresses = config.addresses.filter((a) => matches(a.address));
		if (!addresses.length) {
			// Without an address, the traffic must still go into the tunnel instead of bypassing it.
			const capture = version === 6 && routesAll(config, 6);
			return { method: new Variant('s', capture ? 'link-local' : 'disabled') };
		}
		const dns = config.dns.filter((d) => matches(d));
		return {
			method: new Variant('s', 'manual'),
			'address-data': new Variant(
				'aa{sv}',
				addresses.map((a) => ({ address: new Variant('s', a.address), prefix: new Variant('u', a.prefix) })),
			),
			...(dns.length && {
				dns: version === 4 ? new Variant('au', dns.map(ipv4Number)) : new Variant('aay', dns.map(ipv6Bytes)),
			}),
			// Like wg-quick: while connected, only the DNS servers of the VPN are used.
			...(config.dns.length && {
				'dns-priority': new Variant('i', -50),
				'dns-search': new Variant('as', ['~', ...config.dnsSearch]),
			}),
		};
	};

	return {
		wireguard: {
			'private-key': new Variant('s', config.privateKey),
			peers: new Variant('aa{sv}', peers),
			...(config.listenPort && { 'listen-port': new Variant('u', config.listenPort) }),
			...(config.fwmark && { fwmark: new Variant('u', config.fwmark) }),
			...(config.mtu && { mtu: new Variant('u', config.mtu) }),
		},
		ipv4: ip(4),
		ipv6: ip(6),
	};
}

/** NetworkManager expects the four bytes in memory order. */
export function ipv4Number(ip: string): number {
	return Buffer.from(ip.split('.').map(Number)).readUInt32LE();
}

export function ipv6Bytes(ip: string): Buffer {
	const hex = new URL(`http://[${ip}]`).hostname.slice(1, -1); // normalizes embedded IPv4 addresses
	const [head = '', tail] = hex.split('::');
	const groups = (part: string) => (part ? part.split(':') : []);
	const start = groups(head);
	const end = groups(tail ?? '');
	const all = [...start, ...Array(8 - start.length - end.length).fill('0'), ...end];
	return Buffer.from(all.map((g) => g.padStart(4, '0')).join(''), 'hex');
}

/** Bytes transferred since the interface was created, that is since connecting. */
export async function readTraffic(iface: string): Promise<{ received: number; sent: number } | undefined> {
	const read = async (file: string) => Number(await readFile(`/sys/class/net/${iface}/statistics/${file}`, 'utf8'));
	try {
		const [received, sent] = await Promise.all([read('rx_bytes'), read('tx_bytes')]);
		return { received, sent };
	} catch {
		return undefined;
	}
}
