import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, shell, Tray } from 'electron';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { setHttpsProgram } from './https-service.ts';
import { NetworkManager } from './nm.ts';
import { Plugins, type Plugin } from './plugins.ts';
import { Settings } from './settings.ts';
import { Switcher, type Guard } from './switcher.ts';
import type { Changes, Connection, KillSwitch, OpenConnect, PickedFile, Snapshot } from './types.ts';
import { cleanOptions } from './wireguard.ts';

const settings = new Settings(path.join(app.getPath('userData'), 'settings.json'));
const nm = new NetworkManager(settings);

/**
 * The kill switch only knows the packets of WireGuard. Other VPNs, including those of plugins, need the normal
 * network to connect, so it ends for them.
 */
const guard: Guard = {
	async expect(tunnel) {
		const { mode } = settings.killSwitch;
		if (mode === 'always' && tunnel && tunnel.kind !== 'wireguard') {
			throw new Error(`The kill switch is set to always, and it only allows WireGuard VPNs. Change it in the settings to use ${tunnel.name}.`);
		}
		const block = mode === 'always' || (mode === 'connected' && tunnel?.kind === 'wireguard');
		await (block ? nm.lock() : nm.unlock());
	},
	active: () => nm.locked(),
};
const switcher = new Switcher([nm], () => void refresh(), guard);
const plugins = new Plugins(path.join(process.env.XDG_DATA_HOME || path.join(app.getPath('home'), '.local/share'), 'own-vpn'));
const labelsFile = path.join(app.getPath('userData'), 'labels.json');
let labels: Record<string, string> = {};
let window: BrowserWindow | undefined;
let tray: Tray | undefined;
let quitting = false;

// ---- State ----

let latest: Snapshot = { connections: [], plugins: [], killSwitch: { ...settings.killSwitch, active: false } };
/** Per connection: when the server was last heard, to notice when it stops answering */
const heard = new Map<string, { received: number; sent: number; at: number }>();

async function takeSnapshot(): Promise<Snapshot> {
	try {
		const connections = (await switcher.list()).map((listed): Connection => {
			const connection: Connection = { ...listed, label: labels[listed.id] ?? defaultLabel(listed.name) };
			connection.silent = isSilent(connection);
			return connection;
		});
		for (const c of connections) if (c.silent) otherWay(c);
		return { connections, plugins: plugins.installed.map((p) => p.info), killSwitch: { ...settings.killSwitch, active: settings.killSwitch.mode !== 'off' && (await nm.locked()) } };
	} catch (error) {
		console.error(error);
		return { connections: [], plugins: plugins.installed.map((p) => p.info), killSwitch: { ...settings.killSwitch, active: false }, problem: 'NetworkManager is not running. Own VPN needs it to manage connections.' };
	}
}

/**
 * WireGuard has no real "connected" state, so an unreachable server looks like a working connection.
 * If we keep sending but hear nothing, tell the user. A healthy server answers data after ten seconds at the latest.
 * Without data, it is only heard every two minutes, while we send a few small packets to keep the connection open.
 */
function isSilent({ id, traffic }: Connection): boolean {
	if (!traffic) {
		heard.delete(id);
		return false;
	}
	const last = heard.get(id);
	if (!last || traffic.received !== last.received) {
		heard.set(id, { ...traffic, at: Date.now() });
		return false;
	}
	const sent = traffic.sent - (traffic.received === 0 ? 0 : last.sent);
	const limit = traffic.received === 0 ? 6_000 : sent > 400 ? 25_000 : 180_000;
	return sent > 0 && Date.now() - last.at > limit;
}

const triedOtherWay = new Map<string, number>();

/** The network may have changed since connecting, and the new one may block UDP, or HTTPS may not be needed any more. */
function otherWay({ id, options }: Connection): void {
	if (!options || Date.now() - (triedOtherWay.get(id) ?? 0) < 30_000) return;
	triedOtherWay.set(id, Date.now());
	void nm.tryOtherWay(id).catch((error) => console.error(error)).then(refresh);
}

const defaultLabel = (name: string) => name.replace(/[^\p{L}\p{N}]/gu, '').slice(0, 3).toUpperCase() || 'VPN';

let refreshing: Promise<void> | undefined;
let again = false;

/** Reads the current state and shows it. Calls during a running refresh are merged into one. */
function refresh(): Promise<void> {
	if (refreshing) {
		again = true;
		return refreshing;
	}
	refreshing = (async () => {
		do {
			again = false;
			latest = await takeSnapshot();
			if (plugins.shareDns(latest.connections)) again = true;
			if (window && !window.isDestroyed()) window.webContents.send('snapshot', latest);
			updateTray();
		} while (again);
	})().finally(() => (refreshing = undefined));
	return refreshing;
}

// ---- Labels ----

async function loadLabels(): Promise<void> {
	try {
		labels = JSON.parse(await readFile(labelsFile, 'utf8'));
	} catch {
		labels = {};
	}
}

async function setLabel(id: string, label: string | undefined): Promise<void> {
	if (label) labels[id] = label.slice(0, 3);
	else delete labels[id];
	await mkdir(path.dirname(labelsFile), { recursive: true });
	await writeFile(`${labelsFile}.tmp`, JSON.stringify(labels, null, '\t'));
	await rename(`${labelsFile}.tmp`, labelsFile);
}

// ---- Window and tray ----

const asset = (name: string) => path.join(__dirname, name);

function showWindow(): void {
	if (window) {
		window.show();
		window.focus();
		return;
	}
	window = new BrowserWindow({
		width: 440,
		height: 660,
		minWidth: 360,
		minHeight: 420,
		title: 'Own VPN',
		icon: asset('icon.png'),
		autoHideMenuBar: true,
		backgroundColor: '#00000000',
		webPreferences: { preload: asset('preload.cjs') },
	});
	window.webContents.setWindowOpenHandler(({ url }) => {
		if (url.startsWith('https://')) void shell.openExternal(url);
		return { action: 'deny' };
	});
	window.webContents.on('will-navigate', (event) => event.preventDefault());
	window.on('close', (event) => {
		if (quitting) return;
		event.preventDefault();
		window!.hide();
	});
	void window.loadFile(asset('index.html'));
}

let trayState = '';

function updateTray(): void {
	const { connections, killSwitch } = latest;
	const tunnels = connections.filter((c) => c.role === 'tunnel');
	const others = [connections.filter((c) => c.role === 'network'), connections.filter((c) => c.role === 'filter')];
	const current = tunnels.find((c) => c.state !== 'off');
	const blocked = killSwitch.active && !current;
	const unblock = blocked && killSwitch.mode === 'connected';
	// Rebuilding the menu closes it on some desktops, so only do that if something visible changed.
	const state = JSON.stringify([blocked, unblock, connections.map((c) => [c.id, c.name, c.state, c.role])]);
	if (!tray || state === trayState) return;
	trayState = state;

	tray.setImage(trayImage(current?.state === 'on'));
	tray.setToolTip(current?.state === 'on' ? `Connected to ${current.name}` : blocked ? 'Blocked by the kill switch' : 'Not connected');
	const item = (c: Connection) => ({
		label: c.name,
		type: 'checkbox' as const,
		checked: c.state === 'on',
		click: () => {
			trayState = ''; // the click toggled the check mark, set it to the real state again
			void fromTray(c.state === 'on' ? switcher.disconnect(c.id) : switcher.connect(c.id));
		},
	});
	tray.setContextMenu(
		Menu.buildFromTemplate([
			...tunnels.map(item),
			...others.filter((list) => list.length).flatMap((list) => [{ type: 'separator' as const }, ...list.map(item)]),
			{ type: 'separator' },
			{ label: unblock ? 'Unblock' : 'Disconnect', enabled: !!current || unblock, click: () => void fromTray(switcher.disconnect()) },
			{ label: 'Open Own VPN', click: showWindow },
			{ label: 'Quit', click: () => app.quit() },
		]),
	);
}

const trayImage = (on: boolean) => nativeImage.createFromBuffer(readFileSync(asset(on ? 'tray-on.png' : 'tray-off.png')));

async function fromTray(action: Promise<void>): Promise<void> {
	try {
		await action;
	} catch (error) {
		dialog.showErrorBox('Own VPN', (error as Error).message);
	}
	await refresh();
}

// ---- Requests of the window ----

function cleanName(value: unknown): string {
	const name = String(value).trim();
	if (!name) throw new Error('Enter a name.');
	if (name.length > 60) throw new Error('This name is too long.');
	return name;
}

function cleanServer(value: unknown): string {
	const server = String(value).trim();
	// The path is part of the address at some universities, e.g. vpn.example.edu/students
	if (!/^(https:\/\/)?[\p{L}\p{N}.-]+(:\d+)?(\/[^\s,]*)?$/u.test(server)) throw new Error('Enter the address of the VPN server, like vpn.example.edu.');
	return server;
}

const PROTOCOLS = ['anyconnect', 'gp', 'pulse', 'nc', 'f5', 'fortinet', 'array'];

function cleanProtocol(value: unknown): string {
	if (!PROTOCOLS.includes(String(value))) throw new Error('Choose the type of the VPN.');
	return String(value);
}

async function readConfig(file: string): Promise<string> {
	if ((await stat(file)).size > 1_000_000) throw new Error('This file is too large to be a VPN configuration.');
	return readFile(file, 'utf8');
}

const requests = {
	snapshot: async () => {
		await refresh();
		return latest;
	},
	connect: (id: string) => switcher.connect(String(id)),
	disconnect: (id?: string) => switcher.disconnect(id === undefined ? undefined : String(id)),
	pickFile: async (): Promise<PickedFile | null> => {
		const { filePaths } = await dialog.showOpenDialog(window!, {
			title: 'Choose a VPN configuration',
			filters: [
				{ name: 'VPN configuration', extensions: ['conf', 'ovpn'] },
				{ name: 'All files', extensions: ['*'] },
			],
			properties: ['openFile'],
		});
		const file = filePaths[0];
		if (!file) return null;
		const isWireGuard = /^\s*\[Interface\]/im.test(await readConfig(file));
		return { path: file, name: path.parse(file).name, type: isWireGuard ? 'wireguard' : 'openvpn' };
	},
	importFile: async (file: PickedFile): Promise<string[]> => {
		const name = cleanName(file.name);
		if (file.type === 'openvpn') {
			await nm.addOpenVpn(name, path.resolve(String(file.path)));
			return [];
		}
		return (await nm.addWireGuard(name, await readConfig(String(file.path)))).warnings;
	},
	importText: async (name: string, text: string): Promise<string[]> =>
		(await nm.addWireGuard(cleanName(name), String(text))).warnings,
	addOpenConnect: async (vpn: OpenConnect) => {
		await nm.addOpenConnect({
			name: cleanName(vpn.name),
			server: cleanServer(vpn.server),
			protocol: cleanProtocol(vpn.protocol),
		});
	},
	change: async (id: string, changes: Changes) => {
		await nm.change(String(id), {
			name: cleanName(changes.name),
			label: '',
			...(changes.split !== undefined && { split: !!changes.split }),
			...(changes.server !== undefined && { server: cleanServer(changes.server) }),
			...(changes.protocol !== undefined && { protocol: cleanProtocol(changes.protocol) }),
			...(changes.options !== undefined && { options: cleanOptions(changes.options) }),
		});
		await setLabel(String(id), String(changes.label).trim());
	},
	remove: async (id: string) => {
		await nm.remove(String(id));
		await setLabel(String(id), undefined);
	},
	setKillSwitch: async ({ mode, lan }: KillSwitch) => {
		const before = settings.killSwitch.mode;
		settings.killSwitch = { mode: (['connected', 'always'] as const).find((m) => m === mode) ?? 'off', lan: !!lan };
		await settings.save();
		const tunnel = (await switcher.list()).find((c) => c.role === 'tunnel' && c.state === 'on');
		if (mode === 'always') await nm.rememberAddresses(); // it cannot look them up any more later
		if (tunnel?.kind === 'wireguard') await switcher.connect(tunnel.id, true);
		else if (tunnel) {
			if (mode === 'always') await switcher.disconnect();
		} else if (before === 'connected' && mode === 'connected' && (await nm.locked())) await nm.lock(); // still blocks after a failure
		else await guard.expect();
	},
	installPlugin: async (): Promise<string | null> => {
		const { filePaths } = await dialog.showOpenDialog(window!, {
			title: 'Choose a plugin',
			filters: [
				{ name: 'Plugin', extensions: ['tar.gz', 'tgz', 'gz'] },
				{ name: 'All files', extensions: ['*'] },
			],
			properties: ['openFile'],
		});
		if (!filePaths[0]) return null;
		const plugin = await plugins.install(
			filePaths[0],
			async ({ name, version }) => {
				const { response } = await dialog.showMessageBox(window!, {
					type: 'warning',
					message: `Install the plugin ${name} ${version}?`,
					detail: 'Plugins are programs that run with your user rights. They can read your files, including the keys of your VPNs. Only install plugins from people you trust.',
					buttons: ['Cancel', 'Install'],
					defaultId: 0,
					cancelId: 0,
				});
				return response === 1;
			},
			(old) => switcher.remove(old),
		);
		if (plugin) usePlugin(plugin);
		return plugin?.manifest.id ?? null;
	},
	removePlugin: async (id: string) => {
		const plugin = plugins.find(String(id));
		// Nothing could end its connections later. A broken plugin must still be removable.
		for (const { id, state } of await plugin.list()) if (state !== 'off') await switcher.disconnect(id).catch(console.error);
		switcher.remove(plugin);
		await plugins.remove(String(id));
	},
	pluginSettings: (id: string) => plugins.find(String(id)).settings(),
	savePlugin: (id: string, values: Record<string, string | boolean>) => plugins.find(String(id)).save(values),
};

function usePlugin(plugin: Plugin): void {
	plugin.on('open', (url) => void shell.openExternal(url)); // only http and https, checked by the plugin class
	switcher.add(plugin);
}

// ---- Start ----

if (!app.requestSingleInstanceLock()) {
	app.quit();
} else {
	app.on('second-instance', showWindow);
	app.on('before-quit', () => (quitting = true));
	app.on('will-quit', () => {
		// the VPN itself stays connected
		nm.stop();
		void plugins.stop();
	});
	app.on('window-all-closed', () => {});

	for (const [name, handler] of Object.entries(requests)) {
		ipcMain.handle(name, async (_event, ...args) => {
			// Electron adds a technical prefix to errors, so return them as values instead.
			try {
				return { value: await (handler as (...args: unknown[]) => unknown)(...args) };
			} catch (error) {
				return { error: (error as Error).message };
			} finally {
				if (name !== 'snapshot') void refresh();
			}
		});
	}

	void app.whenReady().then(async () => {
		app.setName('Own VPN');
		Menu.setApplicationMenu(
			Menu.buildFromTemplate([
				{ label: 'File', submenu: [{ role: 'quit', accelerator: 'Ctrl+Q' }] },
				{ role: 'editMenu' },
				{ role: 'viewMenu' },
			]),
		);
		setHttpsProgram(asset('https.cjs'));
		await loadLabels();
		await settings.load();
		await plugins.load();
		plugins.installed.forEach(usePlugin);
		tray = new Tray(trayImage(false));
		tray.on('click', showWindow);
		if (!process.argv.includes('--hidden')) showWindow();

		await nm.start()
			.then(() => (settings.killSwitch.mode === 'always' ? nm.lock() : settings.killSwitch.mode === 'off' ? nm.unlock() : undefined))
			.catch((error) => console.error(error));
		await refresh();
		setInterval(() => {
			if (latest.connections.some((c) => c.traffic)) void refresh();
		}, 2000);
	});
}
