import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { test } from 'node:test';

test('ends if its network device does not exist, and asks for an address', { timeout: 10_000 }, async () => {
	const program = new URL('../src/https.ts', import.meta.url).pathname;
	const child = spawn(process.execPath, [program, '127.0.0.1', '0', 'none'], { env: { ...process.env, OWN_VPN_URL: 'nonsense' } });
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
	const child = spawn(process.execPath, [program, '127.0.0.1', String(port), 'lo'], { env: { ...process.env, OWN_VPN_URL: 'https://127.0.0.1:1/x' } });
	t.after(() => child.kill());
	let output = '';
	child.stdout.on('data', (data) => (output += data));
	while (!/trying again[^]*trying again/.test(output)) await new Promise((resolve) => setTimeout(resolve, 50));
	assert.match(output, /ready/);
	assert.equal(child.exitCode, null);
});
