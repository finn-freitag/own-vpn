/**
 * Carries the packets of one WireGuard connection over HTTPS, for networks that block UDP. WireGuard sends them
 * to a local port, and this program passes them on to server/https on the VPN server.
 *
 * It is a program of its own, so that the VPN stays connected when the app is closed. It ends when the network
 * device of the connection disappears.
 *
 *   OWN_VPN_URL=https://example.com/TOKEN node https.cjs ADDRESS LOCAL_PORT DEVICE WIREGUARD_PORT
 */
import { createSocket } from 'node:dgram';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { isIP } from 'node:net';
import { connect, type TLSSocket } from 'node:tls';

const BINARY = 2;
const PING = 9;
/** Packets are dropped if more than this is waiting, like in a normal network. */
const QUEUE = 512 * 1024;
const PING_INTERVAL = 10_000;
/** The server answers every ping. Without an answer, the network has probably changed. */
const SILENCE = 16_000;

const [address = '', port = '', device = '', wireguard = ''] = process.argv.slice(2);
const url = new URL(process.env.OWN_VPN_URL!);
const host = url.hostname.replace(/^\[|\]$/g, '');

/** A message with the mask that clients have to use. It is zero, so the data stays as it is. */
function frame(op: number, data: Uint8Array): Buffer {
	const long = data.length > 125;
	const header = long ? 8 : 6;
	const out = Buffer.alloc(header + data.length);
	out[0] = 0x80 | op;
	out[1] = 0x80 | (long ? 126 : data.length);
	if (long) out.writeUInt16BE(data.length, 2);
	out.set(data, header);
	return out;
}

const udp = createSocket('udp4');
/** The latest packet before the connection was ready. WireGuard would only repeat it after five seconds. */
let early: Buffer | undefined;
let tunnel: TLSSocket | undefined;
let delay = 500;

udp.on('message', (packet, from) => {
	if (from.port !== Number(wireguard)) return; // every program on this computer can send something here
	if (!tunnel) early = packet;
	else if (tunnel.writableLength < QUEUE) tunnel.write(frame(BINARY, packet));
});
udp.on('error', (error) => {
	console.error(error.message);
	process.exit(1);
});

function open(): void {
	const socket = connect({
		host: address,
		port: Number(url.port || 443),
		...(!isIP(host) && { servername: host }),
		ALPNProtocols: ['http/1.1'],
		// WireGuard encrypts the packets and checks both sides. HTTPS only gets them through the network, even if
		// the server has no certificate for its name, or if a school or company inspects HTTPS.
		rejectUnauthorized: false,
	});
	socket.setNoDelay(true);
	socket.setTimeout(SILENCE, () => socket.destroy(new Error('the server does not answer')));
	socket.on('secureConnect', () => {
		socket.write(
			`GET ${url.pathname} HTTP/1.1\r\nHost: ${url.host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n` +
				`Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n\r\n`,
		);
	});
	// Only what the server sends counts as a sign of life, not what we send.
	const alive = setInterval(() => tunnel === socket && socket.write(frame(PING, Buffer.alloc(0))), PING_INTERVAL);
	let heard = Date.now();
	const watch = setInterval(() => Date.now() - heard > SILENCE && socket.destroy(new Error('the server does not answer')), 1000);

	let buffer: Buffer<ArrayBuffer> = Buffer.alloc(0);
	socket.on('data', (chunk: Buffer<ArrayBuffer>) => {
		heard = Date.now();
		buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
		if (tunnel !== socket) {
			const end = buffer.indexOf('\r\n\r\n');
			if (end < 0) return;
			const status = buffer.subarray(0, buffer.indexOf('\r\n')).toString('latin1');
			if (!/^HTTP\/1\.1 101 /.test(status)) return void socket.destroy(new Error(`the server answered ${status}`));
			buffer = buffer.subarray(end + 4);
			tunnel = socket;
			delay = 500;
			if (early) socket.write(frame(BINARY, early));
			early = undefined;
			console.log('connected');
		}
		while (buffer.length >= 2) {
			const short = buffer[1]!;
			if (short > 126) return void socket.destroy(new Error('the server sent something else'));
			const header = short === 126 ? 4 : 2;
			if (buffer.length < header) break;
			const end = header + (short === 126 ? buffer.readUInt16BE(2) : short);
			if (buffer.length < end) break;
			if (buffer[0] === (0x80 | BINARY)) udp.send(buffer.subarray(header, end), Number(wireguard), '127.0.0.1');
			buffer = buffer.subarray(end);
		}
	});
	let reason = 'the server closed the connection';
	socket.on('error', (error) => (reason = error.message));
	socket.on('close', () => {
		clearInterval(alive);
		clearInterval(watch);
		if (tunnel === socket) tunnel = undefined;
		console.log(`${reason}, trying again`);
		setTimeout(open, delay);
		delay = Math.min(delay * 2, 5000);
	});
}

let last = Date.now();
setInterval(() => {
	if (existsSync(`/sys/class/net/${device}`)) last = Date.now();
	else if (Date.now() - last > 15_000) process.exit(0);
}, 1000);

udp.bind(Number(port), '127.0.0.1', () => {
	open();
	console.log('ready');
});
