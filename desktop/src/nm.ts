import { execFile } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { networkInterfaces, userInfo } from 'node:os';
import { promisify } from 'node:util';
import { Message, MessageType, systemBus, Variant, type MessageBus } from '@jellybrick/dbus-next';
import type { Joined } from './auto.ts';
import { freePort, startHttps, stopHttps } from './https-service.ts';
import {
	DEFAULT_MTU, dnsAddresses, HTTPS, KILL_SWITCH, killSwitchProfile, killSwitchText, linkProfile, ORIGIN, PART, wireGuardSettings, withSecrets,
	type Endpoint, type Link, type Settings,
} from './profiles.ts';
import type { Settings as AppSettings } from './settings.ts';
import type { Listed, Source } from './switcher.ts';
import type { Changes, OpenConnect, State, WireGuardOptions } from './types.ts';
import { contains, defaultOptions, parseWireGuard } from './wireguard.ts';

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

const USER_DISCONNECTED = 2;

/** Value of NMConnectivityState: a website for the login gets in the way */
const PORTAL = 2;
/** ms */
const PORTAL_TIMEOUT = 3000;

/** These run on top of a network */
const NO_NETWORKS = ['vpn', 'wireguard', 'tun', 'ip-tunnel', 'loopback'];
/** These have no router with a hardware address, so the connection itself has to do */
const WITHOUT_ROUTER = ['gsm', 'cdma', 'pppoe', 'dummy'];

// Flags of AddConnection2 and Update2
const TO_DISK = 0x1;
const IN_MEMORY = 0x2;
/** Only allowed together with IN_MEMORY */
const VOLATILE = 0x10;
const NO_AUTOCONNECT = 0x20;
const NO_REAPPLY = 0x40;

/** WireGuard repeats a lost first packet after a bit more than five seconds. A server that has not answered by then is probably blocked. */
const DIRECT_TIMEOUT = 6500;
const HTTPS_TIMEOUT = 12_000;

interface Active {
	path: string;
	uuid: string;
	state: number;
}

interface Profile extends Listed {
	path: string;
	interfaceName?: string;
}

/** Temporary profile that was made from the one of the user, see profiles.ts */
interface Copy {
	path: string;
	uuid: string;
	origin: string;
	part: 'main' | 'hop';
	https: boolean;
	interfaceName: string;
	/** Set while it is in use */
	active?: Active;
}

interface Lock {
	path: string;
	variant: 0 | 1;
	signature: string;
	active?: Active;
}

interface Known {
	profiles: Profile[];
	copies: Copy[];
	locks: Lock[];
}

/** The keys of this VPN are not available to the app, for example because the desktop keeps them. */
class UnreadableKey extends Error {
	constructor() {
		super('The private key of this VPN cannot be read. Remove it and add its configuration again.');
	}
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
 * Emits "change" whenever something about them may have changed, and "unprotected" with the name of a VPN that had to
 * start without our routing rules.
 */
export class NetworkManager extends EventEmitter<{ change: []; unprotected: [name: string] }> implements Source {
	private bus: MessageBus;
	private reasons = new Map<string, number>();
	/** The latest request to start a connection, it must be visible before a disconnect looks for active ones. */
	private activation: Promise<unknown> = Promise.resolve();
	/** Connections made of temporary profiles that are being started */
	private starting = new Map<string, { cancel: AbortController; done: Promise<void> }>();
	private ending = new Set<string>();
	/** When the user ended a connection, here or somewhere else */
	endedByUser = 0;
	/** Routers of the current networks: their hardware address, or null while waiting for it */
	private routers = new Map<string, string | null>();
	/** When the address of a server was looked up */
	private resolved = new Map<string, number>();
	private locking: Promise<unknown> = Promise.resolve();
	private settings: AppSettings;

	constructor(settings: AppSettings) {
		super();
		this.settings = settings;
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
		if (message.member === 'NameOwnerChanged') this.routers.clear();
		if (message.interface === ACTIVE && message.member === 'StateChanged') {
			this.reasons.set(message.path!, message.body[1] as number);
			if (message.body[0] === DEACTIVATED && message.body[1] === USER_DISCONNECTED) this.endedByUser = Date.now();
		}
		const relevant =
			message.member === 'NameOwnerChanged' ||
			message.interface === ACTIVE ||
			message.path?.startsWith(SETTINGS) ||
			(message.path === ROOT && message.member === 'PropertiesChanged') ||
			message.path?.startsWith(`${ROOT}/ActiveConnection`) ||
			// A network can be active before its gateway is known.
			/\/IP[46]Config\//.test(message.path ?? '');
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
					return ['vpn', 'wireguard', 'dummy'].includes(type) ? { path, uuid, state } : null;
				} catch {
					return null; // it ended in the meantime
				}
			}),
		);
		return all.filter((a) => a !== null);
	}

	/** The networks that the computer is in, without VPNs and without those that lead nowhere, like the ones of virtual machines */
	async networks(): Promise<Joined[]> {
		const paths = await this.property<string[]>(ROOT, NM, 'ActiveConnections');
		for (const path of this.routers.keys()) if (!paths.includes(path)) this.routers.delete(path);
		const all = await Promise.all(paths.map((path) => this.network(path).catch(() => null))); // it ended in the meantime
		return all.filter((n) => n !== null);
	}

	private async network(path: string): Promise<Joined | null> {
		const get = <T>(name: string) => this.property<T>(path, ACTIVE, name);
		const [type, state] = [await get<string>('Type'), await get<number>('State')];
		if (NO_NETWORKS.includes(type) || state !== ACTIVATED) return null;
		const [ip4, ip6, profile, uuid, name, devices] = await Promise.all([
			get<string>('Ip4Config'), get<string>('Ip6Config'), get<string>('Connection'), get<string>('Uuid'), get<string>('Id'), get<string[]>('Devices'),
		]);
		const gatewayOf = (config: string, version: 4 | 6) =>
			config === '/' ? '' : this.property<string>(config, `${NM}.IP${version}Config`, 'Gateway').catch(() => '');
		const gateway = (await gatewayOf(ip4, 4)) || (await gatewayOf(ip6, 6));
		if (!gateway) return null;

		if (type === '802-11-wireless') {
			const settings = (await this.call(profile, PROFILE, 'GetSettings')) as Settings;
			const key = settings['802-11-wireless-security']?.['key-mgmt']?.value;
			return { path, id: `wifi ${uuid}`, name, ...((!key || key === 'none' || key === 'owe') && { open: true }) };
		}
		if (WITHOUT_ROUTER.includes(type)) return { path, id: `connection ${uuid}`, name };
		// Every cable uses the same connection, so only the router tells the networks apart.
		const full = `${name} (${gateway})`;
		if (gateway.includes(':')) return { path, id: `router ${gateway}`, name: full };
		const device = devices[0] ? await this.property<string>(devices[0], `${NM}.Device`, 'Interface') : '';
		const router = this.routers.get(path) || (await hardwareAddress(gateway, device));
		if (router) this.routers.set(path, router);
		else if (!this.routers.has(path) && this.settings.auto.vpn) {
			this.routers.set(path, null);
			void askRouter(gateway, device).then(() => {
				if (this.routers.get(path) === null) this.routers.set(path, '');
				this.emit('change');
			});
		}
		return { path, id: router ? `router ${router}` : '', name: full, ...(this.routers.get(path) === null && { pending: true }) };
	}

	/** Whether the network redirects everything to a website for the login. Not every system checks that. */
	async portal(): Promise<boolean> {
		const latest = () => this.property<number>(ROOT, NM, 'Connectivity').catch(() => 0);
		if (!(await this.property<boolean>(ROOT, NM, 'ConnectivityCheckEnabled').catch(() => false))) return false;
		// Right after joining, the latest result is still the one of the network before. An answer can take 20 s.
		const now = this.call(ROOT, NM, 'CheckConnectivity');
		return (await Promise.race([now, sleep(PORTAL_TIMEOUT).then(latest)]).catch(latest)) === PORTAL;
	}

	async list(): Promise<Listed[]> {
		return Promise.all(
			(await this.profiles()).map(async ({ path: _, interfaceName, ...connection }) => {
				if (connection.state === 'on' && interfaceName) connection.traffic = await readTraffic(interfaceName);
				return connection;
			}),
		);
	}

	private async profiles(): Promise<Profile[]> {
		return (await this.known()).profiles;
	}

	private async known(): Promise<Known> {
		const [paths, active] = await Promise.all([
			this.call(SETTINGS, `${NM}.Settings`, 'ListConnections') as Promise<string[]>,
			this.active(),
		]);
		const all = await Promise.all(
			paths.map(async (path) => {
				try {
					return { path, settings: (await this.call(path, PROFILE, 'GetSettings')) as Settings };
				} catch {
					return null; // deleted in the meantime, or it belongs to another user
				}
			}),
		);
		const known: Known = { profiles: [], copies: [], locks: [] };
		for (const { path, settings } of all.filter((p) => p !== null)) {
			const uuid: string = settings.connection!.uuid!.value;
			const user: Record<string, string> = settings.user?.data?.value ?? {};
			const interfaceName: string = settings.connection!['interface-name']?.value ?? '';
			const own = active.find((a) => a.uuid === uuid);
			if (user[ORIGIN]) {
				known.copies.push({ path, uuid, origin: user[ORIGIN], part: user[PART] === 'hop' ? 'hop' : 'main', https: !!user[HTTPS], interfaceName, active: own });
			} else if (user[KILL_SWITCH]) {
				known.locks.push({ path, variant: interfaceName.endsWith('1') ? 1 : 0, signature: user[KILL_SWITCH], active: own });
			} else {
				const profile = this.toProfile(path, settings, own);
				if (profile) known.profiles.push(profile);
			}
		}
		for (const profile of known.profiles) {
			const copies = known.copies.filter((c) => c.origin === profile.id && c.active);
			if (!copies.length) continue;
			const main = copies.find((c) => c.part === 'main');
			profile.state = STATES[main?.active!.state ?? DEACTIVATING]!;
			if (!main && !this.starting.has(profile.id) && !this.ending.has(profile.id)) void this.disconnect(profile.id).catch(console.error); // something else ended the second of two VPNs
			if (copies.some((c) => c.https)) profile.https = true;
		}
		for (const p of known.profiles) if (this.starting.has(p.id)) p.state = 'connecting';
		known.profiles.sort((a, b) => a.name.localeCompare(b.name));
		return known;
	}

	private async find(id: string): Promise<Profile> {
		const profile = (await this.profiles()).find((p) => p.id === id);
		if (!profile) throw new Error('This connection no longer exists.');
		return profile;
	}

	async connect(id: string): Promise<void> {
		const profile = await this.find(id);
		const { options } = profile;
		if (!options) return this.activate(profile);
		try {
			await this.starts(id, (cancel) => this.connectCopies(profile, options, cancel));
		} catch (error) {
			if (!(error instanceof UnreadableKey) || !this.isPlain(options)) throw error;
			await this.activate(profile);
			this.emit('unprotected', profile.name);
		}
	}

	async disconnect(id: string): Promise<void> {
		const starting = this.starting.get(id);
		starting?.cancel.abort();
		await this.activation.catch(() => {});
		await this.deactivate((await this.active()).filter((a) => a.uuid === id));
		await this.end(id);
		await starting?.done;
	}

	/** Ends the temporary profiles of a connection. */
	private async end(id: string): Promise<void> {
		this.ending.add(id);
		try {
			const copies = (await this.known()).copies.filter((c) => c.origin === id);
			copies.sort((a) => (a.part === 'main' ? -1 : 1));
			await this.deactivate(copies.filter((c) => c.active).map((c) => c.active!));
			await Promise.all(copies.filter((c) => !c.active).map((c) => this.call(c.path, PROFILE, 'Delete').catch(() => {})));
			if (copies.some((c) => c.https)) await stopHttps(id);
		} finally {
			this.ending.delete(id);
		}
	}

	/** Whether NetworkManager could run it on its own, except for the protection against routes of the network */
	private isPlain(options: WireGuardOptions): boolean {
		return options.role === 'tunnel' && !options.via && options.https === 'never' && this.settings.killSwitch.mode === 'off';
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
		await this.activated(path);
	}

	private async activated(path: string): Promise<void> {
		// No time limit here: the user may still be entering a password, and NetworkManager has its own limits.
		let state: number;
		while ((state = await this.stateOf(path)) < ACTIVATED) await sleep(150);
		if (state !== ACTIVATED) {
			await sleep(50); // the signal with the reason may still be on its way
			throw new Error(REASONS[this.reasons.get(path) ?? 0] ?? 'The connection failed.');
		}
	}

	// ---- WireGuard with our own routing rules, see profiles.ts ----

	/** Looks up the addresses of the servers. This works better before the current VPN ends or the kill switch starts. */
	async prepare(id: string): Promise<void> {
		const profile = await this.find(id).catch(() => undefined);
		if (profile?.options) await this.links(profile, profile.options).catch(() => {});
	}

	private async originalOf(path: string): Promise<Settings> {
		const settings = (await this.call(path, PROFILE, 'GetSettings')) as Settings;
		const secrets = await this.call(path, PROFILE, 'GetSecrets', 's', ['wireguard']).catch(() => {
			throw new UnreadableKey();
		});
		const all = withSecrets(settings, secrets as Settings);
		if (!all.wireguard!['private-key']?.value) throw new UnreadableKey();
		return all;
	}

	private async resolve(host: string): Promise<string> {
		if (Date.now() - (this.resolved.get(host) ?? 0) < 30_000) return this.settings.addresses[host]!;
		try {
			// While everything is blocked, some systems wait for the DNS server for a long time.
			const late = sleep(host in this.settings.addresses ? 1500 : 10_000).then(() => Promise.reject(new Error('timeout')));
			const { address } = await Promise.race([lookup(host), late]);
			this.resolved.set(host, Date.now());
			if (this.settings.addresses[host] !== address) {
				this.settings.addresses[host] = address;
				await this.settings.save();
			}
			return address;
		} catch {
			const known = this.settings.addresses[host];
			if (known) return known;
			throw new Error(`The address of ${host} could not be looked up.`);
		}
	}

	private async endpoint(text: string | undefined): Promise<Endpoint | undefined> {
		const [, host, port] = /^\[?(.*?)\]?:(\d+)$/.exec(text ?? '') ?? [];
		return host && port ? { address: await this.resolve(host), port: Number(port) } : undefined;
	}

	/** Looks up all servers, for the time when the kill switch does not allow that. */
	async rememberAddresses(): Promise<void> {
		await Promise.all((await this.profiles()).map((p) => this.prepare(p.id)));
	}

	/** The one or two WireGuard connections that a VPN consists of, in the order in which they start */
	private async links(profile: Profile, options: WireGuardOptions): Promise<{ link: Link; options: WireGuardOptions }[]> {
		const { lan, mode } = this.settings.killSwitch;
		const make = async ({ path }: Profile, own: WireGuardOptions, rest: Partial<Link> & Pick<Link, 'kind'>) => {
			const original = await this.originalOf(path);
			const peers: Record<string, Variant<any>>[] = original.wireguard!.peers!.value;
			const url = own.https === 'never' ? undefined : new URL(own.httpsUrl);
			const link: Link = {
				original,
				origin: profile.id,
				username: userInfo().username,
				// NetworkManager looks up names again if the server moves, so leave that to it where possible.
				endpoints: rest.kind === 'tunnel' && this.isPlain(options) ? [] : await Promise.all(peers.map((p) => this.endpoint(p.endpoint?.value))),
				https: url && { address: await this.resolve(url.hostname.replace(/^\[|\]$/g, '')), port: Number(url.port || 443) },
				lan: lan || mode === 'off',
				killSwitch: mode !== 'off',
				...rest,
			};
			return { link, options: own };
		};
		if (options.role === 'network') {
			const splitDns = await this.splitDns();
			return [await make(profile, options, { kind: 'network', networks: options.networks, domains: splitDns ? options.domains : [] })];
		}
		if (!options.via) return [await make(profile, options, { kind: 'tunnel' })];

		const first = (await this.profiles()).find((p) => p.id === options.via);
		if (!first?.options) throw new Error(`The VPN in front of ${profile.name} no longer exists. Edit ${profile.name} and choose another one.`);
		// The second server is reached through the first one, so HTTPS only makes sense for the first.
		const second = await make(profile, { ...options, https: 'never' }, { kind: 'tunnel' });
		const servers = second.link.endpoints.filter((e) => !!e).map((e) => e.address);
		const hop = await make(first, first.options, { kind: 'hop', networks: servers.map((a) => `${a}/${a.includes(':') ? 128 : 32}`) });
		if (hop.link.endpoints.some((e) => e && servers.includes(e.address))) throw new Error(`${first.name} and ${profile.name} use the same server.`);
		const peers: Record<string, Variant<any>>[] = hop.link.original.wireguard!.peers!.value;
		if (!servers.every((s) => contains(peers.flatMap((p) => p['allowed-ips']?.value ?? []), s))) {
			throw new Error(`${first.name} does not forward traffic to the server of ${profile.name}.`);
		}
		second.link.behind = hop.link.original.wireguard!.mtu?.value || DEFAULT_MTU;
		return [hop, second];
	}

	private async connectCopies(profile: Profile, options: WireGuardOptions, cancel: AbortSignal): Promise<void> {
		if (options.role === 'network') checkOverlap(options.networks, profile.interfaceName);
		const links = await this.links(profile, options);
		cancel.throwIfAborted();
		await this.end(profile.id); // leftovers
		for (const { link, options: own } of links) {
			const https = own.https === 'always';
			cancel.throwIfAborted();
			const device = await this.startLink(link, https);
			if (own.https === 'never' || (await answers(device, https ? HTTPS_TIMEOUT : DIRECT_TIMEOUT, cancel))) continue;
			cancel.throwIfAborted();
			if (!https) {
				await this.startLink(link, true);
				if (await answers(device, HTTPS_TIMEOUT, cancel)) continue;
				cancel.throwIfAborted();
			}
			const name: string = link.original.connection!.id!.value;
			throw new Error(https ? `${name} does not answer over HTTPS.` : `${name} does not answer, neither directly nor over HTTPS.`);
		}
	}

	/**
	 * Starts one WireGuard connection and returns its network device. If it is already running, it starts anew:
	 * NetworkManager can change the server of a running one, but it loses the preshared key then.
	 */
	private async startLink(link: Link, https: boolean): Promise<string> {
		const own: string = link.original.connection!.uuid!.value;
		const device: string = link.original.connection!['interface-name']!.value;
		const url = this.settings.connections[own]?.httpsUrl;
		if (https && (!url || !link.https)) throw new Error('The address for HTTPS is missing.');
		let local: { port: number; source: number } | undefined;
		if (https) {
			const source: number = link.original.wireguard!['listen-port']?.value || (await freePort('0.0.0.0'));
			local = { source, port: await startHttps(link.origin, url!, link.https!.address, device, source) };
		}
		const part = link.kind === 'hop' ? 'hop' : 'main';
		const old = (await this.known()).copies.filter((c) => c.origin === link.origin && c.part === part && c.active);
		await this.deactivate(old.map((c) => c.active!));
		this.activation = this.addAndActivate(linkProfile(link, local), 'volatile');
		await this.activated((await this.activation) as string);
		if (!https && old.some((c) => c.https)) await stopHttps(link.origin);
		return device;
	}

	/** Adds one of our own profiles and starts it. "volatile" ones disappear when they are disconnected. */
	private async addAndActivate(settings: Settings, persist: 'volatile' | 'disk'): Promise<string> {
		const flags = persist === 'disk' ? TO_DISK : IN_MEMORY;
		const profile = (await this.call(SETTINGS, `${NM}.Settings`, 'AddConnection2', 'a{sa{sv}}ua{sv}', [settings, flags | NO_AUTOCONNECT, {}])) as string;
		try {
			const active = (await this.call(ROOT, NM, 'ActivateConnection', 'ooo', [profile, '/', '/'])) as string;
			// Only now, because an unused volatile profile would be deleted at once. Without settings, they stay as they are.
			if (persist === 'volatile') await this.call(profile, PROFILE, 'Update2', 'a{sa{sv}}ua{sv}', [{}, IN_MEMORY | VOLATILE | NO_REAPPLY, {}]);
			return active;
		} catch (error) {
			await this.call(profile, PROFILE, 'Delete').catch(() => {});
			throw error;
		}
	}

	/** For a VPN that stopped answering: changes between the direct way and HTTPS, if the user allows both. */
	async tryOtherWay(id: string): Promise<void> {
		if (this.starting.has(id) || (await this.property<string>(ROOT, NM, 'PrimaryConnection')) === '/') return;
		const { profiles, copies, locks } = await this.known();
		const profile = profiles.find((p) => p.id === id);
		if (!profile?.options || !copies.some((c) => c.origin === id && c.active)) return;
		const [first] = await this.links(profile, profile.options);
		if (first!.options.https !== 'auto') return;
		await this.starts(id, async (cancel) => {
			// Without the kill switch, programs would use the normal network for a moment.
			const block = first!.link.kind === 'tunnel' && !locks.length;
			if (block) await this.lock({ mode: 'connected', lan: true });
			try {
				cancel.throwIfAborted();
				await this.startLink(first!.link, !profile.https);
			} finally {
				if (block) await this.unlock();
			}
		});
	}

	/** Runs something that starts temporary profiles, so that it can be cancelled by disconnecting. */
	private async starts(id: string, action: (cancel: AbortSignal) => Promise<void>): Promise<void> {
		const cancel = new AbortController();
		const done = action(cancel.signal);
		const starting = { cancel, done: done.catch(() => {}) };
		this.starting.set(id, starting);
		try {
			await done;
		} catch (error) {
			await this.end(id).catch(console.error);
			throw cancel.signal.aborted ? new Error(REASONS[2]) : error;
		} finally {
			if (this.starting.get(id) === starting) this.starting.delete(id);
			this.emit('change');
		}
	}

	/** Whether different domains can have different DNS servers */
	private async splitDns(): Promise<boolean> {
		const mode = await this.property<string>(`${ROOT}/DnsManager`, `${NM}.DnsManager`, 'Mode').catch(() => '');
		return mode === 'systemd-resolved' || mode === 'dnsmasq';
	}

	// ---- Kill switch ----

	/** Starts the kill switch, or changes it to the current settings without a gap. */
	lock(killSwitch = this.settings.killSwitch): Promise<void> {
		return this.queue(async () => {
			const { addresses } = this.settings;
			const { locks, profiles } = await this.known();
			const hosts = profiles.filter((p) => p.options).flatMap((p) => [p.server, p.options!.httpsUrl && new URL(p.options!.httpsUrl).hostname]);
			const servers = [...new Set(hosts.map((h) => h.replace(/^\[|\]$/g, '')).map((h) => (isIP(h) ? h : addresses[h] ?? '')).filter(Boolean))].sort();
			const current = locks.find((l) => l.signature === killSwitchText(killSwitch, servers) && l.active?.state === ACTIVATED);
			if (!current) {
				const variant = locks.some((l) => l.variant === 0) ? 1 : 0;
				await this.removeLocks(locks.filter((l) => l.variant === variant));
				const profile = killSwitchProfile(killSwitch, servers, variant, userInfo().username);
				await this.activated(await this.addAndActivate(profile, killSwitch.mode === 'always' ? 'disk' : 'volatile'));
			}
			await this.removeLocks(locks.filter((l) => l !== current && l.path !== current?.path));
		});
	}

	unlock(): Promise<void> {
		return this.queue(async () => this.removeLocks((await this.known()).locks));
	}

	async locked(): Promise<boolean> {
		return (await this.known()).locks.some((l) => l.active?.state === ACTIVATED);
	}

	private queue(action: () => Promise<void>): Promise<void> {
		const next = this.locking.then(action);
		this.locking = next.catch(() => {});
		return next;
	}

	private async removeLocks(locks: Lock[]): Promise<void> {
		await this.deactivate(locks.filter((l) => l.active).map((l) => l.active!));
		await Promise.all(locks.map((l) => this.call(l.path, PROFILE, 'Delete').catch(() => {}))); // volatile ones are already gone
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
		const used = new Set((await this.profiles()).map((p) => p.interfaceName));
		const uuid = await this.add(name, 'wireguard', wireGuardSettings(config), interfaceName(name, used));
		if (config.fallback) {
			this.settings.connections[uuid] = { https: 'auto', httpsUrl: config.fallback };
			await this.settings.save();
		}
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
	async change(id: string, { name, split, server, protocol, options }: Changes): Promise<void> {
		const { kind } = await this.find(id);
		const args = ['connection.id', name];
		if (kind !== 'wireguard' && split !== undefined) {
			const value = split ? 'yes' : 'no';
			args.push('ipv4.never-default', value, 'ipv6.never-default', value);
		}
		if (kind === 'openconnect') {
			if (server) args.push('+vpn.data', `gateway=${server}`);
			if (protocol) args.push('+vpn.data', `protocol=${protocol}`);
		}
		await nmcli('connection', 'modify', id, ...args);
		if (kind === 'wireguard' && options) {
			this.settings.connections[id] = options;
			await this.settings.save();
		}
	}

	async remove(id: string): Promise<void> {
		await this.disconnect(id);
		await this.call((await this.find(id)).path, PROFILE, 'Delete');
		delete this.settings.connections[id];
		await this.settings.save();
	}

	private toProfile(path: string, settings: Settings, active: Active | undefined): Profile | null {
		const get = (section: string, key: string) => settings[section]?.[key]?.value;
		const type = get('connection', 'type');
		if (type !== 'vpn' && type !== 'wireguard') return null;

		const uuid: string = get('connection', 'uuid');
		const base = {
			path,
			id: uuid,
			role: 'tunnel' as const,
			name: get('connection', 'id') as string,
			state: STATES[active?.state ?? 0] ?? 'off',
		};
		if (type === 'wireguard') {
			const peers: Record<string, Variant<any>>[] = get('wireguard', 'peers') ?? [];
			const defaults = defaultOptions(
				peers.flatMap((p) => p['allowed-ips']?.value ?? []),
				[...new Set<string>([4, 6].flatMap((v) => get(`ipv${v}`, 'dns-search') ?? []))],
			);
			const options = { ...defaults, ...this.settings.connections[uuid] };
			const servers = dnsAddresses(settings);
			return {
				...base,
				role: options.role,
				options,
				// Only told to plugins. For a tunnel, the system uses these servers for everything anyway.
				...(options.role === 'network' && options.domains.length && servers.length && { dns: { domains: options.domains, servers } }),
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
}

/** From the kernel, which only knows it after it sent something there */
async function hardwareAddress(ip: string, device: string): Promise<string> {
	const lines = (await readFile('/proc/net/arp', 'utf8')).split('\n').map((l) => l.split(/\s+/));
	return lines.find((l) => l[0] === ip && l[5] === device && l[2] !== '0x0')?.[3] ?? '';
}

/** Makes the kernel ask for the hardware address, and waits for it. */
async function askRouter(ip: string, device: string): Promise<void> {
	const socket = createSocket('udp4');
	socket.on('error', () => {});
	for (let i = 0; i < 15 && !(await hardwareAddress(ip, device)); i++) {
		if (i % 5 === 0) socket.send('', 9, ip, () => {}); // the port for things to discard
		await sleep(200);
	}
	socket.close();
}

/** Linux allows 15 characters. */
function interfaceName(name: string, used: Set<string | undefined>): string {
	const base = `wg-${name.toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 9) || 'vpn'}`;
	let result = base;
	for (let i = 2; used.has(result); i++) result = base + i;
	return result;
}

/** Waits until the server has answered, that is until something was received. */
async function answers(device: string, timeout: number, cancel: AbortSignal): Promise<boolean> {
	for (const end = Date.now() + timeout; Date.now() < end && !cancel.aborted; await sleep(50)) {
		if ((await readTraffic(device))?.received) return true;
	}
	return false;
}

/** At home, the home network is already there. Elsewhere, the same addresses could belong to something else. */
function checkOverlap(networks: string[], own: string | undefined): void {
	for (const [device, addresses = []] of Object.entries(networkInterfaces())) {
		if (device === own) continue;
		const used = addresses.find(({ address, netmask }) => !/^(255\.){3}255$|^ffff(:ffff){7}$/.test(netmask) && contains(networks, address.replace(/%.*/, '')));
		if (used) throw new Error(`This computer is already in a network with these addresses (${used.address}), so it does not need this VPN here.`);
	}
}

/** Bytes transferred since the interface was created, that is since connecting. */
async function readTraffic(iface: string): Promise<{ received: number; sent: number } | undefined> {
	const read = async (file: string) => Number(await readFile(`/sys/class/net/${iface}/statistics/${file}`, 'utf8'));
	try {
		const [received, sent] = await Promise.all([read('rx_bytes'), read('tx_bytes')]);
		return { received, sent };
	} catch {
		return undefined;
	}
}
