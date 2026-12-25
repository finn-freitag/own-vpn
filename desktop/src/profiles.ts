import { isIPv4, isIPv6 } from 'node:net';
import { Variant } from '@jellybrick/dbus-next';
import type { KillSwitch } from './types.ts';
import { contains, ipv6Bytes, routesAll, type WireGuardConfig } from './wireguard.ts';

/** A profile of NetworkManager, as it is sent over D-Bus */
export type Settings = Record<string, Record<string, Variant<any>>>;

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


// ---- Profiles with more than one VPN, a kill switch or HTTPS ----
//
// The profile of a VPN stays as the user added it. Everything special is part of a temporary copy, which
// NetworkManager forgets after disconnecting. These copies choose the way of a packet with routing rules:
//
//   29990  the HTTPS connection to the VPN server       → normal network
//   29991  addresses of a private network               → main table, which leads into its VPN
//   29992  everything that WireGuard has encrypted      → normal network
//   29995  DNS servers of the VPN                       → VPN
//   30000  the local network, see LOCAL                 → main table, without its default route
//   30001  everything that is not marked                → VPN
//   30010  like 30000, part of the kill switch
//   30011  everything that is not marked                → unreachable, the kill switch
//
// WireGuard marks the packets that it has encrypted. They skip the later rules and use the normal network.

export const MARK = 0x0f56;
const MAIN = 254;
const TUNNEL = 39260;
const LOCK = 39261;
/** Higher than those of normal networks. At home, the direct way to the home network wins. */
const NETWORK_METRIC = 2000;
/** For VPNs without a DNS server. With the kill switch, DNS has to go through the VPN. */
const DEFAULT_DNS = ['9.9.9.9', '149.112.112.112'];

type Family = 4 | 6;

/**
 * What counts as the local network. The router of a network can announce routes to any address, and they would win
 * against the VPN. So only addresses that do not exist on the internet may use them (an attack known as TunnelVision).
 * 100.64.0.0/10 is for providers, and 198.18.0.0/15 for tests and for virtual devices of programs on this computer.
 */
const LOCAL = ['10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '198.18.0.0/15', 'fc00::/7', 'fe80::/10'];
type Dict = Record<string, Variant<any>>;

interface Route { to: string; table?: number; metric?: number; unreachable?: boolean }
interface Rule { priority: number; family?: Family; to?: string; tcpPort?: number; marked?: boolean; unmarked?: boolean; noDefault?: boolean; table: number }

const familyOf = (address: string): Family => (address.includes(':') ? 6 : 4);
export const single = (address: string) => `${address}/${familyOf(address) === 4 ? 32 : 128}`;
const split = (network: string): [string, number] => [network.split('/')[0]!, Number(network.split('/')[1])];

function routeData({ to, table, metric, unreachable }: Route): Dict {
	const [dest, prefix] = split(to);
	return {
		dest: new Variant('s', dest),
		prefix: new Variant('u', prefix),
		...(table && { table: new Variant('u', table) }),
		...(metric && { metric: new Variant('u', metric) }),
		...(unreachable && { type: new Variant('s', 'unreachable') }),
	};
}

function ruleData(rule: Rule, family: Family): Dict {
	const [to, length] = rule.to ? split(rule.to) : [];
	return {
		family: new Variant('i', family === 4 ? 2 : 10),
		priority: new Variant('u', rule.priority),
		table: new Variant('u', rule.table),
		...(to && { to: new Variant('s', to), 'to-len': new Variant('y', length) }),
		...(rule.tcpPort && {
			ipproto: new Variant('y', 6),
			'dport-start': new Variant('q', rule.tcpPort),
			'dport-end': new Variant('q', rule.tcpPort),
		}),
		...(rule.unmarked && { invert: new Variant('b', true) }),
		...((rule.marked || rule.unmarked) && { fwmark: new Variant('u', MARK), fwmask: new Variant('u', 0xffffffff) }),
		...(rule.noDefault && { 'suppress-prefixlength': new Variant('i', 0) }),
	};
}

/** Rules and routes only of this IP version. Rules without an address concern both. */
function routing(family: Family, routes: Route[], rules: Rule[]): Dict {
	const own = routes.filter((r) => familyOf(r.to) === family);
	const ownRules = rules.filter((r) => !r.to || familyOf(r.to) === family);
	return {
		...(own.length && { 'route-data': new Variant('aa{sv}', own.map(routeData)) }),
		...(ownRules.length && { 'routing-rules': new Variant('aa{sv}', ownRules.map((r) => ruleData(r, family))) }),
	};
}

const dnsServers = (family: Family, servers: string[]): Dict =>
	family === 4 ? { dns: new Variant('au', servers.map(ipv4Number)) } : { dns: new Variant('aay', servers.map(ipv6Bytes)) };

export interface Endpoint {
	address: string;
	port: number;
}

const localRules = (priority: number): Rule[] => LOCAL.map((to) => ({ priority, to, table: MAIN, noDefault: true }));

const endpointText = ({ address, port }: Endpoint) => (familyOf(address) === 6 ? `[${address}]:${port}` : `${address}:${port}`);

export interface Link {
	/** The profile of the user, including its keys */
	original: Settings;
	/** "hop" is the first of two VPNs in a row, it only carries the packets of the second. */
	kind: 'tunnel' | 'network' | 'hop';
	/** Id of the connection in the app. For a hop, that is the second VPN. */
	origin: string;
	username: string;
	/** Resolved endpoint of each peer. Without one, NetworkManager looks it up itself. */
	endpoints: (Endpoint | undefined)[];
	/** Server that can carry the packets over HTTPS */
	https?: Endpoint;
	/** network: addresses that belong to it. hop: servers of the second VPN. */
	networks?: string[];
	/** network: domains for its DNS servers, if the system can ask different servers for different domains */
	domains?: string[];
	/** This is the second VPN, and this is the MTU of the first one. */
	behind?: number;
	/** Whether devices in the local network can be reached */
	lan: boolean;
	killSwitch: boolean;
}

export const DEFAULT_MTU = 1420;
const OVERHEAD = 80;

/** Text in the "user" section of temporary profiles, which other programs ignore. */
export const ORIGIN = 'own-vpn.origin';
export const PART = 'own-vpn.part';
export const HTTPS = 'own-vpn.https';
export const KILL_SWITCH = 'own-vpn.kill-switch';

/** DNS servers of a profile as text */
export function dnsAddresses(settings: Settings): string[] {
	const ipv4 = (settings.ipv4?.dns?.value ?? []) as number[];
	const ipv6 = (settings.ipv6?.dns?.value ?? []) as Uint8Array[];
	return [
		...ipv4.map((n) => {
			const bytes = Buffer.alloc(4);
			bytes.writeUInt32LE(n);
			return bytes.join('.');
		}),
		...ipv6.map((bytes) => Buffer.from(bytes).toString('hex').replace(/(.{4})(?!$)/g, '$1:')),
	];
}

/**
 * With "local", WireGuard sends its packets to https.ts on this computer, which waits at "port". It only accepts
 * packets from "source", so that other users of this computer cannot interfere.
 */
export function linkProfile(link: Link, local?: { port: number; source: number }): Settings {
	const { original, kind, lan, killSwitch } = link;
	const value = (section: string, key: string) => original[section]?.[key]?.value;
	const peers: Dict[] = value('wireguard', 'peers') ?? [];
	const https = local && link.endpoints.findIndex((e) => e);
	const servers = link.endpoints.filter((e) => !!e).map((e) => single(e.address));
	const networks = link.networks ?? [];

	const routes: Route[] = [];
	const rules: Rule[] = [];
	if (link.https) rules.push({ priority: 29990, to: single(link.https.address), tcpPort: link.https.port, table: MAIN });
	if (kind === 'tunnel') {
		const allowed = peers.flatMap((p) => p['allowed-ips']?.value as string[] ?? []);
		routes.push(...allowed.map((to) => ({ to, table: TUNNEL })));
		rules.push({ priority: 29992, table: MAIN, marked: true });
		// They often have private addresses, which the local network could claim.
		rules.push(...dnsAddresses(original).filter((a) => contains(LOCAL, a)).map((a) => ({ priority: 29995, to: single(a), table: TUNNEL })));
		if (lan) rules.push(...localRules(30000));
		rules.push({ priority: 30001, table: TUNNEL, unmarked: true });
		// If the first VPN fails, nothing may go directly to the second server.
		if (link.behind) routes.push(...servers.map((to) => ({ to, metric: 9000, unreachable: true })));
	} else {
		routes.push(...networks.map((to) => ({ to, metric: kind === 'network' ? NETWORK_METRIC : 50 })));
		if (kind === 'network') rules.push(...networks.map((to) => ({ priority: 29991, to, table: MAIN })));
	}

	const ip = (family: Family): Dict => {
		const section = `ipv${family}`;
		const addresses: Dict[] = value(section, 'address-data') ?? [];
		const own = routing(family, routes, rules);
		if (!addresses.length) {
			const needed = own['route-data'] || rules.some((r) => r.to && !r.noDefault && familyOf(r.to) === family);
			return needed ? { method: new Variant('s', 'link-local'), ...own } : { method: new Variant('s', 'disabled') };
		}
		return {
			method: new Variant('s', 'manual'),
			'address-data': new Variant('aa{sv}', addresses),
			...own,
			...dns(family),
		};
	};

	const dns = (family: Family): Dict => {
		const section = `ipv${family}`;
		const servers = original[section]?.dns;
		if (kind === 'network' && servers?.value.length && link.domains?.length) {
			return {
				dns: servers,
				'dns-priority': new Variant('i', -50),
				'dns-search': new Variant('as', link.domains.map((d) => `~${d}`)),
			};
		}
		if (kind !== 'tunnel') return {};
		const none = ![4, 6].some((v) => value(`ipv${v}`, 'dns')?.length);
		if (none && !(killSwitch && family === 4)) return {};
		const search: string[] = value(section, 'dns-search') ?? [];
		return {
			...(none ? dnsServers(4, DEFAULT_DNS) : servers && { dns: servers }),
			'dns-priority': new Variant('i', -50),
			'dns-search': new Variant('as', ['~', ...search.filter((d) => d !== '~')]),
		};
	};

	const mtu: number = value('wireguard', 'mtu') || 0;
	const smaller = link.behind ? Math.min(mtu || DEFAULT_MTU, link.behind - OVERHEAD) : mtu;
	const { fwmark: _, mtu: __, ...wireguard } = original.wireguard ?? {};
	const name = value('connection', 'id');
	return {
		connection: {
			id: new Variant('s', `${name} (Own VPN)`),
			type: new Variant('s', 'wireguard'),
			'interface-name': original.connection!['interface-name']!,
			autoconnect: new Variant('b', false),
			permissions: new Variant('as', [`user:${link.username}:`]),
		},
		wireguard: {
			...wireguard,
			peers: new Variant('aa{sv}', peers.map((peer, i) => ({
				...peer,
				...(link.endpoints[i] && { endpoint: new Variant('s', i === https ? `127.0.0.1:${local!.port}` : endpointText(link.endpoints[i])) }),
				// Makes WireGuard contact the server at once, the app waits for the answer.
				...(link.https && !peer['persistent-keepalive']?.value && { 'persistent-keepalive': new Variant('u', 25) }),
			}))),
			fwmark: new Variant('u', MARK),
			...(local && { 'listen-port': new Variant('u', local.source) }),
			...(smaller && { mtu: new Variant('u', smaller) }),
			'peer-routes': new Variant('b', false),
			// NetworkManager then lets the firewall mark the answers of the server too, so that strict firewalls accept them.
			// It also adds routing rules, but they come after ours and change nothing.
			'ip4-auto-default-route': new Variant('i', 1),
			'ip6-auto-default-route': new Variant('i', 1),
		},
		ipv4: ip(4),
		ipv6: ip(6),
		user: { data: new Variant('a{ss}', { [ORIGIN]: link.origin, [PART]: kind === 'hop' ? 'hop' : 'main', ...(local && { [HTTPS]: 'yes' }) }) },
	};
}

/** NetworkManager keeps the keys apart from the rest. This puts them together again. */
export function withSecrets(settings: Settings, secrets: Settings): Settings {
	const known: Dict[] = secrets.wireguard?.peers?.value ?? [];
	const peers: Dict[] = settings.wireguard?.peers?.value ?? [];
	return {
		...settings,
		wireguard: {
			...settings.wireguard,
			...secrets.wireguard,
			peers: new Variant('aa{sv}', peers.map((peer) => ({
				...peer,
				...known.find((k) => k['public-key']?.value === peer['public-key']?.value),
			}))),
		},
	};
}

/** Identifies a running kill switch, to notice when it has to change */
export const killSwitchText = ({ mode, lan }: KillSwitch, servers: string[]) => [mode, lan, ...servers].join(' ');

/**
 * The kill switch: a virtual device without any traffic. Only its rules matter, they make everything unreachable
 * that no VPN takes. There are two variants, so that a new one can start before the old one ends.
 *
 * Firewalls and the kernel drop the answers of a server that they have no route to. So the servers get a route into
 * the device, where everything vanishes. It is only for this check, WireGuard's marked packets do not use it.
 * The router can be affected too, if its address does not count as local: the computer would not even answer when it
 * asks for the hardware address. Its address is not known here, so everything has this route. Programs wait a while
 * then, instead of failing at once. The unreachable route stays behind it, because this one does not count for programs that
 * choose their network device themselves.
 */
export function killSwitchProfile({ mode, lan }: KillSwitch, servers: string[], variant: 0 | 1, username: string): Settings {
	const table = LOCK + variant;
	const priority = 30010 + variant * 10;
	const rules: Rule[] = [
		...(lan ? localRules(priority) : []),
		{ priority: priority + 1, table, unmarked: true },
	];
	const ip = (family: Family, address: string): Dict => ({
		method: new Variant('s', 'manual'),
		'address-data': new Variant('aa{sv}', [{ address: new Variant('s', address), prefix: new Variant('u', family === 4 ? 32 : 128) }]),
		...routing(family, [
			{ to: family === 4 ? '0.0.0.0/0' : '::/0', table, unreachable: true, metric: 9000 },
			...(family === 6 ? [] : [{ to: '0.0.0.0/0', table }]),
			...servers.map((server) => ({ to: single(server), table })),
		], rules),
	});
	return {
		connection: {
			id: new Variant('s', 'Kill switch (Own VPN)'),
			type: new Variant('s', 'dummy'),
			'interface-name': new Variant('s', `own-vpn-lock${variant}`),
			autoconnect: new Variant('b', mode === 'always'),
			permissions: new Variant('as', [`user:${username}:`]),
		},
		ipv4: {
			...ip(4, `192.0.2.${2 + variant}`),
			// The computer itself, where nobody answers. Without this, names would be looked up in the normal network.
			...dnsServers(4, [`192.0.2.${2 + variant}`]),
			'dns-priority': new Variant('i', -40),
			'dns-search': new Variant('as', ['~']),
		},
		ipv6: ip(6, `fd0f:5600::${2 + variant}`),
		user: { data: new Variant('a{ss}', { [KILL_SWITCH]: killSwitchText({ mode, lan }, servers) }) },
	};
}
