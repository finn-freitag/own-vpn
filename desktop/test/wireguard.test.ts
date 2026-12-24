import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ipv4Number, ipv6Bytes, wireGuardSettings } from '../src/nm.ts';
import { parseWireGuard } from '../src/wireguard.ts';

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
