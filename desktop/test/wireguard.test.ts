import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Variant } from '@jellybrick/dbus-next';
import { ipv4Number, killSwitchProfile, linkProfile, wireGuardSettings, withSecrets, type Link, type Settings } from '../src/profiles.ts';
import { cleanOptions, defaultOptions, ipv6Bytes, parseWireGuard } from '../src/wireguard.ts';

const KEY = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=';
const full = `
[Interface]
PrivateKey = ${KEY} # comment
Address = 10.71.0.2/32, fd12::2/128
DNS = 9.9.9.9, intranet.example
[Peer]
PublicKey=${KEY}
PresharedKey = ${KEY}
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`;

test('reads a complete configuration', () => {
	assert.deepEqual(parseWireGuard(full), {
		privateKey: KEY,
		addresses: [{ address: '10.71.0.2', prefix: 32 }, { address: 'fd12::2', prefix: 128 }],
		dns: ['9.9.9.9'],
		dnsSearch: ['intranet.example'],
		peers: [{
			publicKey: KEY,
			presharedKey: KEY,
			endpoint: 'vpn.example.com:51820',
			allowedIps: ['0.0.0.0/0', '::/0'],
			keepalive: 25,
		}],
		warnings: [],
	});
});

test('accepts Windows line endings, a byte order mark and any capitalization', () => {
	const text = '\uFEFF' + full.replace('PrivateKey', 'privatekey').replaceAll('\n', '\r\n');
	assert.equal(parseWireGuard(text).privateKey, KEY);
});

test('never runs commands from a configuration, but mentions them', () => {
	const { warnings } = parseWireGuard(full.replace('DNS =', 'PostUp = rm -rf /\nDNS ='));
	assert.match(warnings.join(), /ignored: PostUp/);
});

test('warns if IPv6 bypasses the VPN', () => {
	assert.match(parseWireGuard(full.replace(', ::/0', '')).warnings.join(), /only covers IPv4/);
});

test('rejects broken configurations', () => {
	const broken: [string, RegExp][] = [
		['hello', /not a WireGuard/],
		['client\nremote vpn.example.com 1194', /not a WireGuard/],
		[full.replace(KEY, 'REPLACE_WITH_YOUR_PRIVATE_KEY'), /private key/],
		[full.replace(/Address.*/, ''), /no address/],
		[full.replace('10.71.0.2/32', '10.71.0.2/33'), /not a valid address/],
		[full.replace(/\[Peer\][^]*/, ''), /no peer/],
		[full.replace('com:51820', 'com'), /not a valid endpoint/],
	];
	for (const [text, message] of broken) assert.throws(() => parseWireGuard(text), message);
});

test('sends IPv6 into the tunnel even without an IPv6 address', () => {
	const method = (text: string) => wireGuardSettings(parseWireGuard(text)).ipv6!.method!.value;
	assert.equal(method(full), 'manual');
	assert.equal(method(full.replace(', fd12::2/128', '')), 'link-local');
	assert.equal(method(full.replace(', fd12::2/128', '').replace(', ::/0', '')), 'disabled');
});

test('converts addresses for NetworkManager', () => {
	assert.equal(ipv4Number('9.9.9.10'), 0x0a090909);
	assert.equal(ipv6Bytes('2620:fe::fe').toString('hex'), '262000fe0000000000000000000000fe');
	assert.equal(ipv6Bytes('::ffff:1.2.3.4').toString('hex'), '00000000000000000000ffff01020304');
	assert.equal(ipv6Bytes('::').toString('hex'), '0'.repeat(32));
	assert.equal(ipv6Bytes('1:2:3:4:5:6:7:8').toString('hex'), '00010002000300040005000600070008');
});

const config = (allowed: string, extra = '') =>
	`${extra}\n[Interface]\nPrivateKey = ${KEY}\nAddress = 10.0.0.2/32, fd00::2/128\nDNS = 10.0.0.1, fritz.box\n[Peer]\nPublicKey = ${KEY}\nPresharedKey = ${KEY}\nEndpoint = vpn.test:51820\nAllowedIPs = ${allowed}\n`;

test('reads the address for HTTPS from a comment', () => {
	assert.equal(parseWireGuard(config('0.0.0.0/0', '# Fallback = https://vpn.test:8443/abc')).fallback, 'https://vpn.test:8443/abc');
	assert.equal(parseWireGuard(config('0.0.0.0/0', '# Fallback is great')).fallback, undefined);
	assert.throws(() => parseWireGuard(config('0.0.0.0/0', '# Fallback = http://vpn.test/abc')), /has to look like/);
});

test('recognizes private networks', () => {
	assert.equal(defaultOptions(['0.0.0.0/0'], []).role, 'tunnel');
	assert.equal(defaultOptions(['0.0.0.0/1', '128.0.0.0/1'], []).role, 'tunnel');
	assert.deepEqual(defaultOptions(['192.168.178.0/24', '0.0.0.0/0'], ['~', 'fritz.box']), {
		role: 'tunnel', networks: ['192.168.178.0/24'], domains: ['fritz.box'], via: '', https: 'never', httpsUrl: '',
	});
	assert.equal(defaultOptions(['192.168.178.0/24'], []).role, 'network');
});

test('checks the options of the user', () => {
	const raw = { role: 'network' as const, networks: ['192.168.178.7/24, fd00:1::/64'], domains: ['~Fritz.box *.lan'], via: 'x', https: 'never' as const, httpsUrl: '' };
	assert.deepEqual(cleanOptions(raw), { ...raw, networks: ['192.168.178.0/24', 'fd00:1::/64'], domains: ['fritz.box', 'lan'], via: '' });
	assert.throws(() => cleanOptions({ ...raw, networks: [''] }), /Enter the addresses/);
	assert.throws(() => cleanOptions({ ...raw, networks: ['0.0.0.0/0'] }), /all addresses/);
	assert.throws(() => cleanOptions({ ...raw, networks: ['192.168.178.0/33'] }), /not a valid address/);
	assert.throws(() => cleanOptions({ ...raw, https: 'auto' }), /Enter the address for HTTPS/);
	assert.throws(() => cleanOptions({ ...raw, https: 'auto', httpsUrl: 'https://vpn.test' }), /has to look like/);
});

/** Rules and routes of a profile in the notation of "ip" */
function routing(profile: Settings, family: 'ipv4' | 'ipv6' = 'ipv4'): string[] {
	const plain = (key: string) => ((profile[family]![key]?.value ?? []) as Record<string, { value: unknown }>[]).map((d) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])));
	return [
		...plain('routing-rules').map((r) => `${r.priority}${r.invert ? ' unmarked' : r.fwmark ? ' marked' : ''}${r.to ? ` to ${r.to}/${r['to-len']}` : ''}${r['dport-start'] ? ` port ${r['dport-start']}` : ''}${'suppress-prefixlength' in r ? ' specific' : ''} table ${r.table}`),
		...plain('route-data').map((r) => `${r.type ?? 'route'} ${r.dest}/${r.prefix}${r.table ? ` table ${r.table}` : ''}`),
	];
}
/** Rules that let only the local network use the routes of the normal network */
const local = (priority: number, networks = ['10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '198.18.0.0/15']) =>
	networks.map((n) => `${priority} to ${n} specific table 254`);
const local6 = (priority: number) => local(priority, ['fc00::/7', 'fe80::/10']);
const original = (allowed: string): Settings => ({
	...wireGuardSettings(parseWireGuard(config(allowed))),
	connection: { id: new Variant('s', 'Home'), 'interface-name': new Variant('s', 'wg-home') },
});
const link = (allowed: string, rest: Partial<Link>): Link => ({
	original: original(allowed), kind: 'tunnel', origin: 'id', username: 'me', lan: true, killSwitch: false, endpoints: [{ address: '203.0.113.1', port: 51820 }], ...rest,
});

test('a tunnel takes everything that is not marked', () => {
	const profile = linkProfile(link('0.0.0.0/0, ::/0', { https: { address: '203.0.113.1', port: 443 } }));
	assert.deepEqual(routing(profile), [
		'29990 to 203.0.113.1/32 port 443 table 254', '29992 marked table 254', '29995 to 10.0.0.1/32 table 39260', ...local(30000), '30001 unmarked table 39260', 'route 0.0.0.0/0 table 39260',
	]);
	assert.deepEqual(routing(profile, 'ipv6'), ['29992 marked table 254', ...local6(30000), '30001 unmarked table 39260', 'route ::/0 table 39260']);
	assert.deepEqual(profile.ipv4!['dns-search']!.value, ['~', 'fritz.box']);
	const peer = profile.wireguard!.peers!.value[0];
	assert.deepEqual([peer.endpoint.value, peer['preshared-key'].value], ['203.0.113.1:51820', KEY]);
	const https = linkProfile(link('0.0.0.0/0', {}), { port: 5000, source: 5001 }).wireguard!;
	assert.deepEqual([https.peers!.value[0].endpoint.value, https['listen-port']!.value], ['127.0.0.1:5000', 5001]);
	assert.equal(linkProfile(link('0.0.0.0/0', { endpoints: [] })).wireguard!.peers!.value[0].endpoint.value, 'vpn.test:51820', 'NetworkManager looks it up');
	assert.ok(!routing(linkProfile(link('0.0.0.0/0', { lan: false }))).some((r) => r.includes('specific')), 'the local network can be blocked');
});

test('the network cannot lead traffic to the internet around the VPN', () => {
	for (const profile of [linkProfile(link('0.0.0.0/0, ::/0', {})), killSwitchProfile({ mode: 'always', lan: true }, [], 0, 'me')]) {
		for (const family of ['ipv4', 'ipv6'] as const) {
			const open = routing(profile, family).filter((r) => r.endsWith('table 254') && !r.includes(' marked') && !r.includes(' to '));
			assert.deepEqual(open, [], 'no rule lets every address use the routes of the network');
		}
	}
	const publicDns = original('0.0.0.0/0');
	publicDns.ipv4!.dns = new Variant('au', [ipv4Number('9.9.9.9')]);
	assert.ok(!routing(linkProfile({ ...link('0.0.0.0/0', {}), original: publicDns })).some((r) => r.startsWith('29995')), 'public servers need no rule');
});

test('does not touch IPv6 if the VPN has none', () => {
	const ipv4Only = original('0.0.0.0/0');
	ipv4Only.ipv6 = { method: new Variant('s', 'disabled') };
	assert.equal(linkProfile({ ...link('0.0.0.0/0', {}), original: ipv4Only }).ipv6!.method!.value, 'disabled');
});

test('a private network only takes its own addresses and domains', () => {
	const profile = linkProfile(link('0.0.0.0/0, ::/0', { kind: 'network', networks: ['192.168.178.0/24'], domains: ['fritz.box'] }));
	assert.deepEqual(routing(profile), ['29991 to 192.168.178.0/24 table 254', 'route 192.168.178.0/24']);
	assert.deepEqual(routing(profile, 'ipv6'), []);
	assert.deepEqual(profile.ipv4!['dns-search']!.value, ['~fritz.box']);
	assert.equal(linkProfile(link('0.0.0.0/0', { kind: 'network', networks: ['192.168.178.0/24'] })).ipv4!.dns, undefined);
});

test('the second of two VPNs never uses the direct way', () => {
	const hop = linkProfile(link('0.0.0.0/0', { kind: 'hop', networks: ['203.0.113.2/32'] }));
	assert.deepEqual(routing(hop), ['route 203.0.113.2/32']);
	const second = linkProfile(link('0.0.0.0/0', { behind: 1420, endpoints: [{ address: '203.0.113.2', port: 1 }] }));
	assert.ok(routing(second).includes('unreachable 203.0.113.2/32'));
	assert.equal(second.wireguard!.mtu!.value, 1340);
});

test('the kill switch blocks both IP versions and names', () => {
	const profile = killSwitchProfile({ mode: 'connected', lan: true }, ['203.0.113.1'], 1, 'me');
	assert.deepEqual(routing(profile), [...local(30020), '30021 unmarked table 39262', 'unreachable 0.0.0.0/0 table 39262', 'route 0.0.0.0/0 table 39262', 'route 203.0.113.1/32 table 39262']);
	assert.deepEqual(routing(profile, 'ipv6'), [...local6(30020), '30021 unmarked table 39262', 'unreachable ::/0 table 39262']);
	assert.deepEqual(profile.ipv4!['dns-search']!.value, ['~']);
	const strict = routing(killSwitchProfile({ mode: 'connected', lan: false }, [], 0, 'me'));
	assert.deepEqual(strict, ['30011 unmarked table 39261', 'unreachable 0.0.0.0/0 table 39261', 'route 0.0.0.0/0 table 39261'], 'also for programs that choose their network device');
	const noDns = original('0.0.0.0/0');
	delete noDns.ipv4!.dns;
	assert.ok(linkProfile({ ...link('0.0.0.0/0', { killSwitch: true }), original: noDns }).ipv4!.dns, 'DNS must go through the VPN');
});

test('puts profiles and their keys together', () => {
	const all = original('0.0.0.0/0');
	const { 'private-key': key, ...rest } = all.wireguard!;
	const [{ 'preshared-key': psk, ...peer }] = rest.peers!.value;
	const secrets = { wireguard: { 'private-key': key!, peers: new Variant('aa{sv}', [{ 'public-key': peer['public-key'], 'preshared-key': psk }]) } };
	const merged = withSecrets({ ...all, wireguard: { ...rest, peers: new Variant('aa{sv}', [peer]) } }, secrets);
	assert.equal(merged.wireguard!['private-key']!.value, KEY);
	assert.equal(merged.wireguard!.peers!.value[0]['preshared-key'].value, KEY);
	assert.equal(merged.wireguard!.peers!.value[0].endpoint.value, 'vpn.test:51820');
});
