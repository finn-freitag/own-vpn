import { BlockList, isIP, isIPv4 } from 'node:net';
import type { WireGuardOptions } from './types.ts';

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
	/** Address of the server for networks that block UDP. Our server adds it as a comment, other apps ignore it. */
	fallback?: string;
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
		const fallback = /^\s*#\s*Fallback\s*=\s*(\S+)/i.exec(raw)?.[1];
		if (fallback) config.fallback = httpsUrl(fallback);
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
export function routesAll(config: { peers: Pick<Peer, 'allowedIps'>[] }, version: 4 | 6): boolean {
	const ips = new Set(config.peers.flatMap((p) => p.allowedIps));
	return version === 4
		? ips.has('0.0.0.0/0') || (ips.has('0.0.0.0/1') && ips.has('128.0.0.0/1'))
		: ips.has('::/0') || (ips.has('::/1') && ips.has('8000::/1'));
}

const EVERYTHING = ['0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '::/0', '::/1', '8000::/1'];

/** How a VPN is used if the user has not chosen anything: one that only reaches some addresses is a private network. */
export function defaultOptions(allowedIps: string[], search: string[]): WireGuardOptions {
	return {
		role: [4, 6].some((v) => routesAll({ peers: [{ allowedIps }] }, v as 4 | 6)) ? 'tunnel' : 'network',
		networks: allowedIps.filter((ip) => !EVERYTHING.includes(ip)),
		domains: search.map((d) => d.replace(/^~/, '')).filter(Boolean),
		via: '',
		https: 'never',
		httpsUrl: '',
	};
}

export function httpsUrl(value: string): string {
	let url: URL | undefined;
	try {
		url = new URL(value.trim());
	} catch {}
	if (url?.protocol !== 'https:' || url.username || url.pathname === '/') {
		throw new Error('The address for HTTPS has to look like https://vpn.example.com/SECRET. "vpn show" on the server prints it.');
	}
	return url.origin + url.pathname;
}

const words = (value: unknown) => String(value).split(/[\s,]+/).filter(Boolean);

export function ipv6Bytes(ip: string): Buffer {
	const hex = new URL(`http://[${ip}]`).hostname.slice(1, -1); // normalizes embedded IPv4 addresses
	const [head = '', tail] = hex.split('::');
	const groups = (part: string) => (part ? part.split(':') : []);
	const start = groups(head);
	const end = groups(tail ?? '');
	const all = [...start, ...Array(8 - start.length - end.length).fill('0'), ...end];
	return Buffer.from(all.map((g) => g.padStart(4, '0')).join(''), 'hex');
}

/** 192.168.178.7/24 → 192.168.178.0 */
function firstAddress(ip: string, prefix: number): string {
	const v4 = isIPv4(ip);
	if (prefix === (v4 ? 32 : 128)) return ip;
	const bytes = v4 ? Buffer.from(ip.split('.').map(Number)) : ipv6Bytes(ip);
	bytes.forEach((byte, i) => (bytes[i] = byte & (0xff00 >> Math.min(8, Math.max(0, prefix - i * 8)))));
	if (v4) return bytes.join('.');
	const hex = bytes.toString('hex').replace(/(.{4})(?!$)/g, '$1:');
	return new URL(`http://[${hex}]`).hostname.slice(1, -1);
}

/** Checks what the user entered. */
export function cleanOptions(raw: WireGuardOptions): WireGuardOptions {
	const role = raw.role === 'network' ? 'network' : 'tunnel';
	const networks = words(raw.networks).map((text) => {
		const { address: ip, prefix } = address(text);
		if (prefix === 0) throw new Error('A private network cannot contain all addresses. Use this VPN for all traffic instead.');
		return `${firstAddress(ip, prefix)}/${prefix}`;
	});
	if (role === 'network' && !networks.length) throw new Error('Enter the addresses of the network, like 192.168.178.0/24.');
	const domains = words(raw.domains).map((domain) => {
		const name = domain.replace(/^(~|\*?\.)/, '').toLowerCase();
		if (!/^[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*$/u.test(name)) throw new Error(`"${domain}" is not a valid domain.`);
		return name;
	});
	const https = (['auto', 'always'] as const).find((mode) => mode === raw.https) ?? 'never';
	const url = String(raw.httpsUrl).trim();
	if (https !== 'never' && !url) throw new Error('Enter the address for HTTPS. "vpn show" on the server prints it.');
	return { role, networks, domains, via: role === 'tunnel' ? String(raw.via) : '', https, httpsUrl: url && httpsUrl(url) };
}

/** Whether an address belongs to one of the networks */
export function contains(networks: string[], ip: string): boolean {
	const list = new BlockList();
	for (const network of networks) {
		const [base = '', prefix] = network.split('/');
		list.addSubnet(base, Number(prefix), isIPv4(base) ? 'ipv4' : 'ipv6');
	}
	return list.check(ip, isIPv4(ip) ? 'ipv4' : 'ipv6');
}
