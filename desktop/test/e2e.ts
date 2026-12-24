/**
 * End-to-end test: the real app and the real NetworkManager with real servers in Docker.
 * It changes the network of the computer it runs on, so only run it in a virtual machine or in CI:
 *
 *   OWN_VPN_E2E=1 node test/e2e.ts [SERVER_IMAGE] [FOLDER_FOR_SCREENSHOTS]
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { _electron, type Page } from 'playwright-core';

if (!process.env.OWN_VPN_E2E) throw new Error('This test changes your network. Set OWN_VPN_E2E=1 to run it anyway.');
const image = process.argv[2] ?? 'own-vpn:test';
const screenshots = process.argv[3];
const temp = mkdtempSync(path.join(tmpdir(), 'own-vpn-e2e-'));

const sh = (command: string, ...args: string[]) =>
	execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const nmcli = (...args: string[]) => sh('nmcli', ...args);
const servers = ['frankfurt', 'sydney'].map((name) => `own-vpn-e2e-${name}`);

function cleanUp(): void {
	for (const line of nmcli('-t', '-f', 'UUID,NAME,TYPE', 'connection', 'show').split('\n')) {
		const [uuid, name, type] = line.split(':');
		if (/^(vpn|wireguard)$/.test(type!) && /^(Frankfurt|Sydney|San Francisco|University|Offline|Company|Old)/.test(name!)) nmcli('connection', 'delete', uuid!);
	}
	try {
		sh('docker', 'rm', '-fv', ...servers);
	} catch {}
}

/** Starts a server and returns its address and a client configuration. */
function startServer(name: string): { address: string; config: string } {
	sh('docker', 'run', '-d', '--name', name, '--cap-add', 'NET_ADMIN',
		'--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0',
		'--sysctl', 'net.ipv6.conf.default.disable_ipv6=0', '--sysctl', 'net.ipv6.conf.all.forwarding=1',
		'-e', 'VPN_HOST=placeholder', '-e', 'VPN_CLIENTS=laptop', image);
	const address = sh('docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name);
	for (let i = 0; ; i++) {
		try {
			const config = sh('docker', 'exec', name, 'vpn', 'show', 'laptop');
			return { address, config: config.replace('Endpoint = placeholder', `Endpoint = ${address}`) };
		} catch (error) {
			if (i > 20) throw error;
			sh('sleep', '0.3');
		}
	}
}

async function eventually(what: string, check: () => boolean | Promise<boolean>, seconds = 15): Promise<void> {
	const end = Date.now() + seconds * 1000;
	while (Date.now() < end) {
		if (await Promise.resolve().then(check).catch(() => false)) return console.log(`ok   ${what}`);
		await new Promise((resolve) => setTimeout(resolve, 200));
	}
	throw new Error(`failed: ${what}`);
}

const route = (ip: string) => /dev (\S+)/.exec(sh('ip', 'route', 'get', ip))?.[1] ?? '';
const received = (server: string) =>
	Number(sh('docker', 'exec', server, 'wg', 'show', 'wg0', 'transfer').split('\t')[1]);
const activeVpns = () =>
	nmcli('-t', '-f', 'NAME,TYPE', 'connection', 'show', '--active')
		.split('\n').filter((l) => /:(vpn|wireguard)$/.test(l)).map((l) => l.split(':')[0]);

async function main(): Promise<void> {
	cleanUp();
	const [frankfurt, sydney] = servers.map(startServer) as [ReturnType<typeof startServer>, ReturnType<typeof startServer>];
	const normalRoute = route('1.1.1.1');

	const app = await _electron.launch({
		executablePath: process.env.ELECTRON ?? path.resolve('node_modules/electron/dist/electron'),
		args: ['.', '--no-sandbox', `--user-data-dir=${temp}/profile`],
	});
	const page = await app.firstWindow();
	page.on('pageerror', (error) => console.error('page error:', error));
	const headline = () => page.locator('#headline').innerText();
	const row = (name: string) => page.locator('li', { has: page.locator('.name', { hasText: new RegExp(`^${name}$`) }) });
	const shot = async (name: string) => {
		if (screenshots) await page.screenshot({ path: path.join(screenshots, `${name}.png`) });
	};
	const paste = async (page: Page, name: string, config: string) => {
		await page.click('#add');
		await page.fill('#form-config [name=text]', config);
		await page.fill('#form-config [name=name]', name);
		await page.click('#form-config .buttons .primary');
	};

	try {
		await eventually('app starts', async () => (await headline()) === 'Not connected');
		await shot('start');

		// Add
		await paste(page, 'Frankfurt', frankfurt.config);
		await eventually('pasted configuration appears', () => row('Frankfurt').isVisible());
		assert.deepEqual(activeVpns(), [], 'adding a VPN must not connect');

		const file = path.join(temp, 'Sydney.conf');
		writeFileSync(file, sydney.config);
		await app.evaluate(({ dialog }, file) => {
			dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [file] });
		}, file);
		await page.click('#add');
		await page.click('#pick');
		await eventually('name is taken from the file', async () => (await page.inputValue('#form-config [name=name]')) === 'Sydney');
		await shot('add');
		await page.click('#form-config .buttons .primary');
		await eventually('configuration from a file appears', () => row('Sydney').isVisible());

		await paste(page, 'Broken', 'hello');
		await eventually('broken configuration is explained', async () =>
			(await page.locator('#form-config .form-error').innerText()).includes('not a WireGuard'));
		await page.click('#form-config [data-close]');

		await page.click('#add');
		await page.click('#tab-login');
		await page.fill('#form-login [name=name]', 'University');
		await page.fill('#form-login [name=server]', 'vpn.example.edu');
		await shot('add-login');
		await page.click('#form-login .buttons .primary');
		await eventually('OpenConnect VPN appears', () => row('University').isVisible());
		assert.match(nmcli('-g', 'vpn.data', 'connection', 'show', 'University'), /gateway = vpn\.example\.edu.*protocol = anyconnect/);

		// Connect and switch
		await row('Frankfurt').locator('.connection').click();
		await eventually('connects to Frankfurt', async () => (await headline()) === 'Frankfurt');
		await eventually('traffic goes through the VPN', () => route('1.1.1.1').startsWith('wg-') && route('2606:4700::1111').startsWith('wg-'));
		await eventually('server receives data', () => received(servers[0]!) > 0);
		await eventually('traffic is shown', async () => /↓ [1-9]/.test(await page.locator('#detail').innerText()));

		await row('Sydney').locator('.connection').click();
		await eventually('switches to Sydney', async () => (await headline()) === 'Sydney');
		assert.deepEqual(activeVpns(), ['Sydney']);
		await eventually('the other server receives data', () => received(servers[1]!) > 0);
		await shot('connected');

		// Edit while connected, the keys must survive
		await row('Sydney').locator('.edit').click();
		await page.fill('#form-edit [name=name]', 'Sydney 2');
		await page.fill('#form-edit [name=label]', 'SYD');
		await shot('edit');
		await page.click('#form-edit .buttons .primary');
		await eventually('is renamed and labelled', async () => (await row('Sydney 2').locator('.label').innerText()) === 'SYD');
		await page.click('#disconnect');
		await eventually('disconnects', async () => (await headline()) === 'Not connected');
		assert.equal(route('1.1.1.1'), normalRoute);
		const before = received(servers[1]!);
		await row('Sydney 2').locator('.connection').click();
		await eventually('connects again after editing', async () => (await headline()) === 'Sydney 2' && received(servers[1]!) > before);

		// Failures
		await row('University').locator('.connection').click();
		await eventually('failed login goes back to the previous VPN', async () => {
			const error = await page.locator('#error').innerText();
			return error.includes('could not ask for the password') && error.includes('connected to Sydney 2 again') && (await headline()) === 'Sydney 2';
		}, 60);

		await row('University').locator('.edit').click();
		await page.check('#form-edit [name=split]');
		await page.click('#form-edit .buttons .primary');
		await eventually('split tunnel is saved', () =>
			nmcli('-g', 'ipv4.never-default,ipv6.never-default', 'connection', 'show', 'University') === 'yes\nyes');

		await paste(page, 'Offline', frankfurt.config.replace(/Endpoint = .*/, 'Endpoint = 192.0.2.1:51820'));
		await eventually('unreachable server is added', () => row('Offline').isVisible());
		await row('Offline').locator('.connection').click();
		await eventually('unreachable server is reported', async () =>
			(await page.locator('#detail').innerText()).includes('does not answer'), 25);

		// Changes made outside of the app
		nmcli('connection', 'down', 'Offline');
		await eventually('notices when something else disconnects', async () => (await headline()) === 'Not connected');
		nmcli('connection', 'up', 'Frankfurt');
		await eventually('notices when something else connects', async () => (await headline()) === 'Frankfurt');

		// Fast clicks: the last one wins
		await row('Sydney 2').locator('.connection').click();
		await row('University').locator('.connection').click();
		await row('Offline').locator('.connection').click();
		await eventually('the last of several fast clicks wins', async () =>
			(await headline()) === 'Offline' && activeVpns().join() === 'Offline');
		await new Promise((resolve) => setTimeout(resolve, 1500));
		assert.deepEqual(activeVpns(), ['Offline']);
		assert.ok(await page.locator('#error').isHidden());
		await row('Frankfurt').locator('.connection').click();
		await eventually('and back', async () => (await headline()) === 'Frankfurt');

		// Remove
		await row('Offline').locator('.edit').click();
		await page.click('#remove');
		assert.ok(await row('Offline').isVisible(), 'removing needs a confirmation');
		await page.click('#remove');
		await eventually('is removed', async () => (await row('Offline').count()) === 0);
		assert.ok(!nmcli('-g', 'NAME', 'connection', 'show').includes('Offline'));

		await app.evaluate(({ app }) => app.quit()).catch(() => {});
		await eventually('the VPN stays connected after quitting', () => activeVpns().join() === 'Frankfurt');
		console.log('all tests passed');
	} catch (error) {
		await shot('failure').catch(() => {});
		console.error('visible text:', await page.locator('body').innerText().catch(() => ''));
		throw error;
	} finally {
		await app.close().catch(() => {});
		cleanUp();
		rmSync(temp, { recursive: true, force: true });
	}
}

await main();
