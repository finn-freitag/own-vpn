/**
 * End-to-end test: the real app and the real NetworkManager with real servers in Docker.
 * It changes the network of the computer it runs on, so only run it in a virtual machine or in CI:
 *
 *   OWN_VPN_E2E=1 node test/e2e.ts [SERVER_IMAGE] [FOLDER_FOR_SCREENSHOTS]
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
		if (/^(vpn|wireguard|dummy)$/.test(type!) && /^(Frankfurt|Sydney|San Francisco|University|Offline|Company|Old|Kill switch \(Own VPN\))/.test(name!)) nmcli('connection', 'delete', uuid!);
	}
	try {
		sh('docker', 'rm', '-fv', ...servers);
	} catch {}
}

/** Starts a server and returns its address, a client configuration and the address for HTTPS. */
function startServer(name: string): { address: string; config: string; https: string } {
	sh('docker', 'run', '-d', '--name', name, '--cap-add', 'NET_ADMIN',
		'--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0',
		'--sysctl', 'net.ipv6.conf.default.disable_ipv6=0', '--sysctl', 'net.ipv6.conf.all.forwarding=1',
		'-e', 'VPN_HOST=placeholder', '-e', 'VPN_CLIENTS=laptop', '-e', 'VPN_HTTPS_PORT=8443', image);
	const address = sh('docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name);
	for (let i = 0; ; i++) {
		try {
			const config = sh('docker', 'exec', name, 'vpn', 'show', 'laptop').replaceAll('placeholder', address);
			const https = /^# Fallback = (.*)\n/m.exec(config)!;
			return { address, config: config.replace(https[0], ''), https: https[1]! };
		} catch (error) {
			if (i > 20) throw error;
			sh('sleep', '0.3');
		}
	}
}

/** A plugin with a tunnel, a tunnel that always fails, a network and a filter. It first wants a file to exist. */
function packPlugin(): string {
	mkdirSync(path.join(temp, 'demo'));
	writeFileSync(path.join(temp, 'demo/plugin.json'), JSON.stringify({
		api: 1, id: 'demo', name: 'Demo', version: '1.0', description: 'Shows what plugins can do.', run: 'plugin.mjs',
	}));
	writeFileSync(path.join(temp, 'demo/plugin.mjs'), `
		import { existsSync, readFileSync, writeFileSync } from 'node:fs';
		import { createInterface } from 'node:readline';
		const ready = () => existsSync(${JSON.stringify(path.join(temp, 'ready'))});
		const file = process.env.OWN_VPN_DATA + '/state';
		const state = existsSync(file) ? JSON.parse(readFileSync(file)) : { color: 'red' };
		const set = (changes) => writeFileSync(file, JSON.stringify(Object.assign(state, changes)));
		const send = (message) => console.log(JSON.stringify(message));
		const methods = {
			list: () => ready() ? { connections: [
				{ id: 'tunnel', name: 'Demo tunnel', role: 'tunnel', state: state.tunnel ?? 'off' },
				{ id: 'broken', name: 'Broken tunnel', role: 'tunnel', state: 'off' },
				{ id: 'network', name: 'Demo network', role: 'network', state: state.network ?? 'off', server: 'a long text that explains something and needs a second line' },
				{ id: 'filter', name: 'Demo filter', role: 'filter', state: state.filter ?? 'off', kind: state.note },
			] } : { problem: 'Something is missing.', command: 'sudo fix-it' },
			connect({ id }) { if (id === 'broken') throw new Error('Out of order.'); set({ [id]: 'on' }); },
			disconnect: ({ id }) => set({ [id]: 'off' }),
			settings: () => [
				{ name: 'color', type: 'select', label: 'Color', value: state.color, options: [{ value: 'red', label: 'Red' }, { value: 'blue', label: 'Blue' }] },
				{ name: 'fast', type: 'checkbox', label: 'Fast', hint: 'Faster than slow', value: !!state.fast },
				{ name: 'note', type: 'textarea', label: 'Note', value: state.note ?? '' },
			],
			save({ values }) { if (values.fast && values.color === 'red') throw new Error('Red is never fast.'); set(values); },
		};
		createInterface({ input: process.stdin }).on('line', (line) => {
			const { id, method, params } = JSON.parse(line);
			try { send({ id, result: methods[method](params) }); } catch (error) { send({ id, error: error.message }); }
		}).on('close', () => process.exit());
		let before = ready();
		setInterval(() => { if (ready() !== before) { before = ready(); send({ event: 'change' }); } }, 200);
	`);
	const archive = path.join(temp, 'demo.tar.gz');
	sh('tar', '-czf', archive, '-C', temp, 'demo');
	return archive;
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
	const dummy = nmcli('-t', '-f', 'NAME,TYPE', 'connection', 'show', '--active').split('\n').find((l) => l.endsWith(':dummy'))!.replace(/:dummy$/, '');

	// Like a malicious router: a route that is more specific than the one of the VPN
	sh('ip', 'route', 'replace', '1.0.0.0/8', 'dev', normalRoute);

	const app = await _electron.launch({
		executablePath: process.env.ELECTRON ?? path.resolve('node_modules/electron/dist/electron'),
		args: ['.', '--no-sandbox', `--user-data-dir=${temp}/profile`],
		env: { ...process.env, XDG_DATA_HOME: path.join(temp, 'data'), XDG_CONFIG_HOME: path.join(temp, 'config') } as Record<string, string>,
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
		assert.deepEqual(activeVpns(), ['Sydney (Own VPN)']);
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
		nmcli('connection', 'down', 'Offline (Own VPN)');
		await eventually('notices when something else disconnects', async () => (await headline()) === 'Not connected');
		nmcli('connection', 'up', 'Frankfurt');
		await eventually('notices when something else connects', async () => (await headline()) === 'Frankfurt');

		// The desktop keeps the key, and nobody can ask for it here. So this fails, but only after NetworkManager has tried.
		const company = path.join(temp, 'Company.conf');
		writeFileSync(company, sydney.config);
		nmcli('connection', 'import', 'type', 'wireguard', 'file', company);
		nmcli('connection', 'modify', 'Company', 'connection.autoconnect', 'no', 'wireguard.private-key', '', 'wireguard.private-key-flags', '1');
		if (activeVpns().includes('Company')) nmcli('connection', 'down', 'Company');
		await new Promise((resolve) => setTimeout(resolve, 1000)); // importing has started it for a moment
		await eventually('a VPN of the system appears', async () => (await row('Company').locator('.state').innerText()) === '');
		await row('Company').locator('.connection').click();
		await eventually('NetworkManager tries a VPN whose key the app cannot read', async () => {
			const error = await page.locator('#error').innerText();
			return error.includes('connected to Frankfurt again') && !error.includes('cannot be read') && (await headline()) === 'Frankfurt';
		}, 60);
		nmcli('connection', 'delete', 'Company');
		await eventually('and it disappears', async () => (await row('Company').count()) === 0);

		// Fast clicks: the last one wins
		await row('Sydney 2').locator('.connection').click();
		await row('University').locator('.connection').click();
		await row('Offline').locator('.connection').click();
		await eventually('the last of several fast clicks wins', async () =>
			(await headline()) === 'Offline' && activeVpns().join() === 'Offline (Own VPN)');
		await new Promise((resolve) => setTimeout(resolve, 1500));
		assert.deepEqual(activeVpns(), ['Offline (Own VPN)']);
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

		// Plugins
		await app.evaluate(({ dialog }, file) => {
			dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [file] });
			dialog.showMessageBox = async () => ({ response: 0, checkboxChecked: false });
		}, packPlugin());
		await page.click('#plugins');
		await page.click('#install');
		await new Promise((resolve) => setTimeout(resolve, 500));
		assert.ok(!existsSync(path.join(temp, 'data/own-vpn/plugins/demo')), 'installing needs a confirmation');
		await app.evaluate(({ dialog }) => {
			dialog.showMessageBox = async () => ({ response: 1, checkboxChecked: false });
		});
		await page.click('#install');
		await eventually('a new plugin says what is missing', async () =>
			(await page.locator('#plugin-problem p').innerText()) === 'Something is missing.' && (await page.locator('#plugin-problem code').innerText()) === 'sudo fix-it');
		await shot('plugin-problem');
		await page.click('#copy');
		await eventually('the command can be copied', async () => (await app.evaluate(({ clipboard }) => clipboard.readText())) === 'sudo fix-it');
		writeFileSync(path.join(temp, 'ready'), '');
		await eventually('the settings appear when it is solved', async () =>
			(await page.locator('#plugin-problem').isHidden()) && (await page.inputValue('#form-plugin [name=color]')) === 'red');
		await page.check('#form-plugin [name=fast]');
		await page.click('#form-plugin .buttons .primary');
		await eventually('the plugin can refuse settings', async () => (await page.locator('#form-plugin .form-error').innerText()) === 'Red is never fast.');
		await page.selectOption('#form-plugin [name=color]', 'blue');
		await page.fill('#form-plugin [name=note]', 'one\ntwo');
		await shot('plugin-settings');
		await page.click('#form-plugin .buttons .primary');
		await eventually('settings are saved', () => /"color":"blue","fast":true,"note":"one\\ntwo"/.test(readFileSync(path.join(temp, 'data/own-vpn/plugin-data/demo/state'), 'utf8')));

		await row('Demo network').locator('.connection').click();
		await eventually('a network runs next to the VPN', async () =>
			(await row('Demo network').locator('.state').innerText()) === 'Connected' && (await headline()) === 'Frankfurt' && activeVpns().join() === 'Frankfurt (Own VPN)');
		await row('Demo filter').locator('.connection').click();
		await eventually('a filter runs next to both', async () =>
			(await row('Demo filter').locator('.state').innerText()) === 'On' && (await page.locator('#filters').isVisible()) && (await headline()) === 'Frankfurt' && activeVpns().join() === 'Frankfurt (Own VPN)');
		assert.ok(await page.evaluate(() => [...document.querySelectorAll('*')].every((e) => e.scrollWidth <= e.clientWidth || getComputedStyle(e).overflowX !== 'auto')), 'nothing is wider than the window');
		await shot('plugin-network');
		await row('Demo tunnel').locator('.connection').click();
		await eventually('a tunnel of a plugin replaces the VPN', async () => (await headline()) === 'Demo tunnel' && !activeVpns().length);
		await row('Broken tunnel').locator('.connection').click();
		await eventually('its failure goes back to the previous tunnel', async () =>
			(await page.locator('#error').innerText()) === 'Out of order. You are connected to Demo tunnel again.' && (await headline()) === 'Demo tunnel');
		await page.click('#disconnect');
		await eventually('the network stays when the tunnel is disconnected', async () => (await headline()) === 'Demo network');
		await row('Demo tunnel').locator('.connection').click();
		await eventually('the tunnel connects again', async () => (await headline()) === 'Demo tunnel');
		await row('Frankfurt').locator('.connection').click();
		await eventually('a VPN replaces the tunnel of a plugin', async () => (await headline()) === 'Frankfurt' && (await row('Demo tunnel').locator('.state').innerText()) === '');
		await row('Demo network').locator('.connection').click();
		await eventually('the network can be left alone', async () => (await row('Demo network').locator('.state').innerText()) === '' && (await headline()) === 'Frankfurt');

		await row('Demo network').locator('.edit').click();
		await page.click('#remove-plugin');
		await page.click('#remove-plugin');
		await eventually('a plugin can be removed', async () =>
			(await row('Demo tunnel').count()) === 0 && (await page.locator('#networks').isHidden()) && (await page.locator('#filters').isHidden()) && !existsSync(path.join(temp, 'data/own-vpn/plugins/demo')));

		// Kill switch
		const killSwitch = async (mode: string) => {
			await page.click('#settings');
			await page.selectOption('#form-settings [name=mode]', mode);
			await shot(`settings-${mode}`);
			await page.click('#form-settings .buttons .primary');
			await eventually(`kill switch: ${mode}`, () => page.locator('#settings-dialog').isHidden());
		};
		const isBlocked = () => {
			try {
				return /^(own-vpn-lock.)?$/.test(route('1.1.1.1')); // everything vanishes in this device
			} catch {
				return true;
			}
		};
		await killSwitch('connected');
		await eventually('the VPN is still connected', async () => (await headline()) === 'Frankfurt' && route('1.1.1.1').startsWith('wg-') && activeVpns().join() === 'Frankfurt (Own VPN)');
		nmcli('connection', 'down', 'Frankfurt (Own VPN)');
		await eventually('the internet is blocked if the VPN ends', async () => (await headline()) === 'Blocked' && isBlocked());
		await shot('blocked');
		await page.click('#disconnect');
		await eventually('until the user allows it', async () => (await headline()) === 'Not connected' && route('1.1.1.1') === normalRoute);
		await killSwitch('off');

		// HTTPS, two VPNs in a row and private networks
		const edit = async (name: string, options: Record<string, string>) => {
			await row(name).locator('.edit').click();
			for (const [key, value] of Object.entries(options)) {
				const field = page.locator(`#form-edit [name=${key}]`);
				await (/^(role|via|https)$/.test(key) ? field.selectOption(value === 'Frankfurt' ? { label: value } : value) : field.fill(value));
			}
			await shot(`edit-${Object.keys(options)[0]}`);
			await page.click('#form-edit .buttons .primary');
			await eventually(`${name} is changed: ${Object.keys(options).join(', ')}`, () => page.locator('#edit-dialog').isHidden());
		};
		await edit('Frankfurt', { https: 'auto', httpsUrl: frankfurt.https });
		sh('docker', 'exec', servers[0]!, 'iptables', '-I', 'INPUT', '!', '-i', 'lo', '-p', 'udp', '--dport', '51820', '-j', 'DROP');
		const beforeHttps = received(servers[0]!);
		await row('Frankfurt').locator('.connection').click();
		await eventually('uses HTTPS if the server does not answer', async () =>
			(await headline()) === 'Frankfurt' && (await page.locator('#extras').innerText()).includes('Over HTTPS') && received(servers[0]!) > beforeHttps, 30);

		await edit('Sydney 2', { via: 'Frankfurt' });
		await row('Sydney 2').locator('.connection').click();
		await eventually('the second VPN only sees the first one', async () =>
			(await headline()) === 'Sydney 2' && sh('docker', 'exec', servers[1]!, 'wg', 'show', 'wg0', 'endpoints').includes(`\t${frankfurt.address}:`), 30);
		assert.deepEqual(activeVpns().sort(), ['Frankfurt (Own VPN)', 'Sydney 2 (Own VPN)']);
		await shot('two-vpns');

		await page.click('#disconnect');
		await eventually('both disconnect', async () => (await headline()) === 'Not connected' && !activeVpns().length && route('1.1.1.1') === normalRoute);
		await edit('Sydney 2', { role: 'network', networks: '10.99.0.0/24' });
		await row('Frankfurt').locator('.connection').click();
		await eventually('connects again', async () => (await headline()) === 'Frankfurt', 30);
		await row('Sydney 2').locator('.connection').click();
		await eventually('a private network runs next to the VPN', async () =>
			(await row('Sydney 2').locator('.state').innerText()) === 'Connected' && (await headline()) === 'Frankfurt' && route('10.99.0.1') !== route('1.1.1.1') && route('1.1.1.1').startsWith('wg-'));
		await row('Sydney 2').locator('.connection').click();
		await eventually('and ends on its own', () => activeVpns().join() === 'Frankfurt (Own VPN)');

		// Automatic, in all networks that are not trusted
		await page.click('#disconnect');
		await eventually('disconnects again', async () => (await headline()) === 'Not connected');
		const automatic = async (change: () => Promise<unknown>) => {
			await page.click('#settings');
			await change();
			await shot('settings-automatic');
			await page.click('#form-settings .buttons .primary');
			await eventually('settings are saved', () => page.locator('#settings-dialog').isHidden());
		};
		const autostart = path.join(temp, 'config/autostart/own-vpn.desktop');
		await automatic(async () => {
			await page.selectOption('#form-settings [name=vpn]', { label: 'Frankfurt' });
			await page.locator('#trusted-list label', { hasText: 'dummy' }).locator('input').check();
		});
		assert.match(readFileSync(autostart, 'utf8'), /^Exec=.*"--hidden"$/m);
		await eventually('does not connect in a trusted network', async () => (await page.locator('#detail').innerText()).includes('You trust this network'));
		assert.deepEqual(activeVpns(), []);
		await automatic(() => page.locator('#trusted-list label', { hasText: 'dummy' }).locator('input').uncheck());
		await eventually('connects by itself in other networks', async () => (await headline()) === 'Frankfurt' && (await page.locator('#extras').innerText()).includes('Automatic'), 30);
		await page.click('#disconnect');
		await eventually('stays off after disconnecting', async () => (await page.locator('#detail').innerText()).includes('when you join a network again'));
		nmcli('connection', 'up', dummy);
		await eventually('connects in the next network', async () => (await headline()) === 'Frankfurt', 30);
		await automatic(async () => {
			await page.selectOption('#form-settings [name=vpn]', '');
			await page.uncheck('#form-settings [name=autostart]');
		});
		assert.ok(!existsSync(autostart));

		await app.evaluate(({ app }) => app.quit()).catch(() => {});
		await eventually('the VPN stays connected after quitting', () => activeVpns().join() === 'Frankfurt (Own VPN)');
		console.log('all tests passed');
	} catch (error) {
		await shot('failure').catch(() => {});
		console.error('visible text:', await page.locator('body').innerText().catch(() => ''));
		throw error;
	} finally {
		await app.close().catch(() => {});
		cleanUp();
		try {
			sh('ip', 'route', 'del', '1.0.0.0/8', 'dev', normalRoute);
		} catch {} // starting the network again has already removed it
		rmSync(temp, { recursive: true, force: true });
	}
}

await main();
