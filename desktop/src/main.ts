import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, shell, Tray } from 'electron';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { NetworkManager, readTraffic } from './nm.ts';
import type { Changes, Connection, OpenConnect, PickedFile, Snapshot } from './types.ts';

const nm = new NetworkManager();
const labelsFile = path.join(app.getPath('userData'), 'labels.json');
let labels: Record<string, string> = {};
let window: BrowserWindow | undefined;
let tray: Tray | undefined;
let quitting = false;

// ---- State ----

let latest: Snapshot = { connections: [] };
/** Per connection: when the server was last heard, to notice when it stops answering */
const heard = new Map<string, { received: number; sent: number; at: number }>();

async function takeSnapshot(): Promise<Snapshot> {
	try {
		const connections = await Promise.all(
			(await nm.list()).map(async ({ path: _, interfaceName, ...profile }): Promise<Connection> => {
				const connection: Connection = { ...profile, label: labels[profile.uuid] ?? defaultLabel(profile.name) };
				if (profile.state === 'on' && interfaceName) connection.traffic = await readTraffic(interfaceName);
				connection.silent = isSilent(connection);
				return connection;
			}),
		);
		return { connections };
	} catch (error) {
		console.error(error);
		return { connections: [], problem: 'NetworkManager is not running. Own VPN needs it to manage connections.' };
	}
}

/**
 * WireGuard has no real "connected" state, so an unreachable server looks like a working connection.
 * If we keep sending but hear nothing, tell the user. A healthy server is heard at least every two minutes.
 */
function isSilent({ uuid, traffic }: Connection): boolean {
	if (!traffic) {
		heard.delete(uuid);
		return false;
	}
	const last = heard.get(uuid);
	if (!last || traffic.received !== last.received) {
		heard.set(uuid, { ...traffic, at: Date.now() });
		return false;
	}
	const limit = traffic.received === 0 ? 6_000 : 180_000;
	return traffic.sent > (traffic.received === 0 ? 0 : last.sent) && Date.now() - last.at > limit;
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
			window?.webContents.send('snapshot', latest);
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

async function setLabel(uuid: string, label: string | undefined): Promise<void> {
	if (label) labels[uuid] = label.slice(0, 3);
	else delete labels[uuid];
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
	const { connections } = latest;
	const current = connections.find((c) => c.state !== 'off');
	// Rebuilding the menu closes it on some desktops, so only do that if something visible changed.
	const state = JSON.stringify(connections.map((c) => [c.uuid, c.name, c.state]));
	if (!tray || state === trayState) return;
	trayState = state;

	tray.setImage(trayImage(current?.state === 'on'));
	tray.setToolTip(current?.state === 'on' ? `Connected to ${current.name}` : 'Not connected');
	tray.setContextMenu(
		Menu.buildFromTemplate([
			...connections.map((c) => ({
				label: c.name,
				type: 'checkbox' as const,
				checked: c.state === 'on',
				click: () => {
					trayState = ''; // the click toggled the check mark, set it to the real state again
					void fromTray(c.state === 'on' ? nm.disconnect() : nm.connect(c.uuid));
				},
			})),
			{ type: 'separator' },
			{ label: 'Disconnect', enabled: !!current, click: () => void fromTray(nm.disconnect()) },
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
	connect: (uuid: string) => nm.connect(String(uuid)),
	disconnect: () => nm.disconnect(),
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
	change: async (uuid: string, changes: Changes) => {
		await nm.change(String(uuid), {
			name: cleanName(changes.name),
			label: '',
			...(changes.split !== undefined && { split: !!changes.split }),
			...(changes.server !== undefined && { server: cleanServer(changes.server) }),
			...(changes.protocol !== undefined && { protocol: cleanProtocol(changes.protocol) }),
		});
		await setLabel(String(uuid), String(changes.label).trim());
	},
	remove: async (uuid: string) => {
		await nm.remove(String(uuid));
		await setLabel(String(uuid), undefined);
	},
};

// ---- Start ----

if (!app.requestSingleInstanceLock()) {
	app.quit();
} else {
	app.on('second-instance', showWindow);
	app.on('before-quit', () => (quitting = true));
	app.on('will-quit', () => nm.stop()); // the VPN itself stays connected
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
		await loadLabels();
		tray = new Tray(trayImage(false));
		tray.on('click', showWindow);
		if (!process.argv.includes('--hidden')) showWindow();

		nm.on('change', () => void refresh());
		await nm.start().catch((error) => console.error(error));
		await refresh();
		setInterval(() => {
			if (latest.connections.some((c) => c.traffic)) void refresh();
		}, 2000);
	});
}
