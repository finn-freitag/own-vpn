import { isIP, isIPv4 } from 'node:net';

export interface Address {
	address: string;
	prefix: number;
}

export interface Peer {
	publicKey: string;
	presharedKey?: string;
	endpoint?: string;
	allowedIps: string[];
	keepalive?: number;
}

export interface WireGuardConfig {
	privateKey: string;
	addresses: Address[];
	dns: string[];
	dnsSearch: string[];
	mtu?: number;
	listenPort?: number;
	fwmark?: number;
	peers: Peer[];
	/** Things the user should know, e.g. settings that are not supported */
	warnings: string[];
}

const KEY = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

function key(value: string, what: string): string {
	if (!KEY.test(value)) throw new Error(`The ${what} in this configuration is not valid.`);
	return value;
}

function number(value: string, what: string, max: number): number {
	const n = /^0x[0-9a-f]+$|^\d+$/i.test(value) ? Number(value) : NaN;
	if (!(n <= max)) throw new Error(`"${value}" is not a valid ${what}.`);
	return n;
}

function address(value: string): Address {
	const [ip = '', prefix, ...rest] = value.split('/');
	const max = isIPv4(ip) ? 32 : 128;
	if (!isIP(ip) || rest.length) throw new Error(`"${value}" is not a valid address.`);
	return { address: ip, prefix: prefix === undefined ? max : number(prefix, 'address', max) };
}

const list = (value: string) => value.split(',').map((v) => v.trim()).filter(Boolean);

/** Parses the configuration format of wg-quick. */
export function parseWireGuard(text: string): WireGuardConfig {
	const config: WireGuardConfig = { privateKey: '', addresses: [], dns: [], dnsSearch: [], peers: [], warnings: [] };
	const ignored = new Set<string>();
	let section = '';
	let peer: Peer | undefined;

	for (const raw of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
		const line = raw.replace(/#.*/, '').trim();
		if (!line) continue;

		const header = /^\[(\w+)\]$/.exec(line);
		if (header) {
			section = header[1]!.toLowerCase();
			if (section === 'peer') config.peers.push((peer = { publicKey: '', allowedIps: [] }));
			else if (section !== 'interface') throw new Error(`Unknown section ${line}, this is not a WireGuard configuration.`);
			continue;
		}

		const split = line.indexOf('=');
		if (split < 0 || !section) throw new Error('This is not a WireGuard configuration.');
		const name = line.slice(0, split).trim();
		const value = line.slice(split + 1).trim();
		const id = `${section}.${name.toLowerCase()}`;

		switch (id) {
			case 'interface.privatekey': config.privateKey = key(value, 'private key'); break;
			case 'interface.address': config.addresses.push(...list(value).map(address)); break;
			case 'interface.dns':
				for (const entry of list(value)) (isIP(entry) ? config.dns : config.dnsSearch).push(entry);
				break;
			case 'interface.mtu': config.mtu = number(value, 'MTU', 65535); break;
			case 'interface.listenport': config.listenPort = number(value, 'port', 65535); break;
			case 'interface.fwmark': config.fwmark = value === 'off' ? 0 : number(value, 'FwMark', 0xffffffff); break;
			case 'peer.publickey': peer!.publicKey = key(value, 'public key'); break;
			case 'peer.presharedkey': peer!.presharedKey = key(value, 'preshared key'); break;
			case 'peer.endpoint':
				if (!/^(\[[0-9a-f:.]+(%\w+)?\]|[^\s:]+):\d+$/i.test(value)) throw new Error(`"${value}" is not a valid endpoint.`);
				peer!.endpoint = value;
				break;
			case 'peer.allowedips':
				peer!.allowedIps.push(...list(value).map(address).map((a) => `${a.address}/${a.prefix}`));
				break;
			case 'peer.persistentkeepalive':
				peer!.keepalive = value === 'off' ? 0 : number(value, 'keepalive', 65535);
				break;
			default: ignored.add(name);
		}
	}

	if (!config.privateKey) throw new Error('The configuration has no private key.');
	if (!config.addresses.length) throw new Error('The configuration has no address.');
	if (!config.peers.length) throw new Error('The configuration has no peer.');
	if (config.peers.some((p) => !p.publicKey)) throw new Error('A peer in this configuration has no public key.');

	if (ignored.size) config.warnings.push(`These settings are not supported and were ignored: ${[...ignored].join(', ')}.`);
	if (routesAll(config, 4) && !routesAll(config, 6)) {
		config.warnings.push('This VPN only covers IPv4. If your network has IPv6, that traffic bypasses the VPN.');
	}
	return config;
}

/** Whether all traffic of an IP version goes through the VPN. Some configs use two halves instead of one /0. */
export function routesAll(config: WireGuardConfig, version: 4 | 6): boolean {
	const ips = new Set(config.peers.flatMap((p) => p.allowedIps));
	return version === 4
		? ips.has('0.0.0.0/0') || (ips.has('0.0.0.0/1') && ips.has('128.0.0.0/1'))
		: ips.has('::/0') || (ips.has('::/1') && ips.has('8000::/1'));
}
