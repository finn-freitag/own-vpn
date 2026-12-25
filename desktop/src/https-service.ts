import { execFile } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { copyFile, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const unitOf = (id: string) => `own-vpn-https-${id}.service`;

/** The bundled https.ts */
let program = '';
export const setHttpsProgram = (file: string) => (program = file);

/**
 * Starts https.ts for a connection and returns its local port. It only accepts packets from the port "source". The user's systemd runs it, so that it
 * survives the app and starts again if it crashes.
 */
export async function startHttps(id: string, url: string, address: string, device: string, source: number): Promise<number> {
	await stopHttps(id);
	const port = await freePort();
	// An AppImage and its content are only available while the app runs. The copy and the AppImage itself stay.
	const folder = path.join(process.env.XDG_RUNTIME_DIR ?? `/run/user/${process.getuid!()}`, 'own-vpn');
	const script = path.join(folder, 'https.cjs');
	await mkdir(folder, { recursive: true, mode: 0o700 });
	await copyFile(program, script);
	try {
		await run('systemd-run', [
			'--user', '--collect', '--quiet', `--unit=${unitOf(id)}`, '--description=Own VPN over HTTPS',
			'--property=Restart=on-failure', '--property=RestartSec=1',
			'--setenv=ELECTRON_RUN_AS_NODE=1',
			'--setenv=OWN_VPN_URL', // without a value here, because every user of the computer can see arguments
			process.env.APPIMAGE ?? process.execPath, script, address, String(port), device, String(source),
		], { env: { ...process.env, OWN_VPN_URL: url } });
	} catch (error) {
		throw new Error(`HTTPS could not be started. ${(error as { stderr?: string }).stderr?.trim() || (error as Error).message}`);
	}
	const line = `0100007F:${port.toString(16).toUpperCase().padStart(4, '0')}`;
	for (const end = Date.now() + 10_000; Date.now() < end; await new Promise((resolve) => setTimeout(resolve, 30))) {
		if ((await readFile('/proc/net/udp', 'utf8')).includes(line)) return port;
	}
	await stopHttps(id);
	throw new Error('HTTPS could not be started.');
}

export async function stopHttps(id: string): Promise<void> {
	await run('systemctl', ['--user', 'stop', unitOf(id)]).catch(() => {}); // usually it is not running
}

/** A free UDP port, by default one that only this computer can reach */
export function freePort(address = '127.0.0.1'): Promise<number> {
	return new Promise((resolve, reject) => {
		const socket = createSocket('udp4');
		socket.once('error', reject);
		socket.bind(0, address, () => {
			const { port } = socket.address();
			socket.close(() => resolve(port));
		});
	});
}
