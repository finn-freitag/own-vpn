import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { createServer } from 'node:tls';

/** Only for this test, it protects nothing */
const selfSigned = {
	privateKey: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFCylxMw9P8xH1TVz
jNKiuvk0AC1v+2BFgloCtyBOucqhRANCAAR8o/FDtTG31r3TSfjgDu46hHZXGKAw
a3gmiOETMK/EC6peFzicSPKo/DJqhPOUWWb33Zq3RVrbF+GJYHxfyvfW
-----END PRIVATE KEY-----`,
	certificate: `-----BEGIN CERTIFICATE-----
MIIBdjCCARugAwIBAgIUSqN0G5HFWmACrPcKLSfmWZXvaUwwCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEdGVzdDAgFw0yNjEyMjUwMDE4MzNaGA8yMTI2MTIwMTAwMTgz
M1owDzENMAsGA1UEAwwEdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHyj
8UO1MbfWvdNJ+OAO7jqEdlcYoDBreCaI4RMwr8QLql4XOJxI8qj8MmqE85RZZvfd
mrdFWtsX4YlgfF/K99ajUzBRMB0GA1UdDgQWBBQnumnCa0Dx0G6vCqmcV9ox8Nia
EzAfBgNVHSMEGDAWgBQnumnCa0Dx0G6vCqmcV9ox8NiaEzAPBgNVHRMBAf8EBTAD
AQH/MAoGCCqGSM49BAMCA0kAMEYCIQD3js/tNWejaqnRwM8sE+JtkZ1TOfEKlxSG
zDLoavCsuQIhAJ3ANL3kO5ATa0+cKcFfquGnlLmJwwnmP5RSuKJbcS+h
-----END CERTIFICATE-----`,
};

test('ends if its network device does not exist, and asks for an address', { timeout: 10_000 }, async () => {
	const program = new URL('../src/https.ts', import.meta.url).pathname;
	const child = spawn(process.execPath, [program, '127.0.0.1', '0', 'none', '1'], { env: { ...process.env, OWN_VPN_URL: 'nonsense' } });
	const [code] = await once(child, 'exit');
	assert.notEqual(code, 0);
});

test('keeps its port and tries again while the server cannot be reached', { timeout: 10_000 }, async (t) => {
	const socket = createSocket('udp4');
	socket.bind(0, '127.0.0.1');
	await once(socket, 'listening');
	const { port } = socket.address();
	socket.close();
	const program = new URL('../src/https.ts', import.meta.url).pathname;
	const child = spawn(process.execPath, [program, '127.0.0.1', String(port), 'lo', '1'], { env: { ...process.env, OWN_VPN_URL: 'https://127.0.0.1:1/x' } });
	t.after(() => child.kill());
	let output = '';
	child.stdout.on('data', (data) => (output += data));
	while (!/trying again[^]*trying again/.test(output)) await new Promise((resolve) => setTimeout(resolve, 50));
	assert.match(output, /ready/);
	assert.equal(child.exitCode, null);
});

test('only accepts packets from WireGuard', { timeout: 10_000 }, async (t) => {
	const open = async () => {
		const socket = createSocket('udp4');
		socket.bind(0, '127.0.0.1');
		await once(socket, 'listening');
		return socket;
	};
	const [wireguard, stranger, unused] = [await open(), await open(), await open()];
	const { port } = unused.address();
	unused.close();
	const { privateKey, certificate } = selfSigned;
	const server = createServer({ key: privateKey, cert: certificate });
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	const packets: string[] = [];
	server.on('secureConnection', (socket) => {
		socket.on('error', () => {});
		socket.once('data', () => {
			socket.write('HTTP/1.1 101 Switching Protocols\r\n\r\n');
			// The mask of the client is zero, so the packets are readable. Every packet is answered.
			socket.on('data', (data: Buffer) => {
				packets.push(data.subarray(6).toString());
				socket.write(Buffer.from([0x82, 2, 111, 107]));
			});
		});
	});
	const program = new URL('../src/https.ts', import.meta.url).pathname;
	const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}/x`;
	const child = spawn(process.execPath, [program, '127.0.0.1', String(port), 'lo', String(wireguard.address().port)], { env: { ...process.env, OWN_VPN_URL: url } });
	t.after(() => {
		child.kill();
		wireguard.close();
		stranger.close();
		server.close();
	});
	let output = '';
	child.stdout.on('data', (data) => (output += data));
	while (!output.includes('connected')) await new Promise((resolve) => setTimeout(resolve, 20));
	stranger.on('message', () => assert.fail('somebody else gets the answers'));
	stranger.send('stranger', port, '127.0.0.1');
	await new Promise((resolve) => setTimeout(resolve, 200));
	wireguard.send('wireguard', port, '127.0.0.1');
	const [answer] = await once(wireguard, 'message');
	assert.equal(String(answer), 'ok');
	assert.deepEqual(packets, ['wireguard']);
});
