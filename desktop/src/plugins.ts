import { spawn, execFile, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { access, mkdir, mkdtemp, readdir, readFile, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { Listed, Source } from './switcher.ts';
import type { Dns, Field, PluginInfo, Role, State } from './types.ts';

/** Version of the message format, see plugins/README.md */
const API = 1;
const STATES: State[] = ['off', 'connecting', 'on', 'disconnecting'];
const ROLES: Role[] = ['tunnel', 'network', 'filter'];
const FIELDS = ['text', 'textarea', 'checkbox', 'select'];

export interface Manifest {
	id: string;
	name: string;
	version: string;
	description: string;
	/** Program to run, relative to the folder of the plugin. JavaScript runs in the Node.js of the app. */
	run: string;
}

const text = (value: unknown, max = 200): string => (typeof value === 'string' ? value.trim().slice(0, max) : '');

const texts = (value: unknown): string[] => (Array.isArray(value) ? value.map((v) => text(v)).filter(Boolean) : []);

export async function readManifest(folder: string): Promise<Manifest> {
	let json: any;
	try {
		json = JSON.parse(await readFile(path.join(folder, 'plugin.json'), 'utf8'));
	} catch {
		throw new Error('This is not a plugin, it has no valid plugin.json.');
	}
	const manifest = {
		id: text(json?.id),
		name: text(json?.name, 40),
		version: text(json?.version, 20),
		description: text(json?.description, 300),
		run: text(json?.run),
	};
	if (json?.api !== API) throw new Error('This plugin was made for another version of Own VPN.');
	if (!/^[a-z][a-z0-9-]{0,30}$/.test(manifest.id) || !manifest.name || !manifest.version) {
		throw new Error('The plugin.json of this plugin is incomplete.');
	}
	const program = path.resolve(folder, manifest.run);
	if (!manifest.run || !program.startsWith(path.resolve(folder) + path.sep)) throw new Error('This plugin has no program.');
	await access(program).catch(() => {
		throw new Error('The program of this plugin is missing.');
	});
	return manifest;
}

/**
 * A running plugin. It is a separate process that answers one JSON message per line.
 * Emits "change" when its connections may have changed and "open" when the user has to visit a page.
 */
export class Plugin extends EventEmitter<{ change: []; open: [url: string] }> implements Source {
	readonly manifest: Manifest;
	private folder: string;
	private data: string;
	private child?: ChildProcessWithoutNullStreams;
	private waiting = new Map<number, { resolve(value: any): void; reject(error: Error): void }>();
	private requests = 0;
	private crashed = 0;
	private stopped = false;
	private problem?: string;
	private command?: string;
	/** DNS servers of active connections of other plugins, they are not part of the system's settings */
	dns: Dns[] = [];

	/** Time to wait after a crash before starting the plugin again */
	static restartDelay = 10_000;
	static timeout = 8_000;

	constructor(manifest: Manifest, folder: string, data: string) {
		super();
		this.manifest = manifest;
		this.folder = folder;
		this.data = data;
	}

	get info(): PluginInfo {
		const { id, name, version, description } = this.manifest;
		return { id, name, version, description, problem: this.problem, command: this.command };
	}

	/** Never fails, so that a broken plugin does not affect other connections. */
	async list(): Promise<Listed[]> {
		try {
			const answer = await this.request('list', { dns: this.dns }, Plugin.timeout);
			this.problem = text(answer?.problem, 500) || undefined;
			this.command = text(answer?.command, 500) || undefined;
			return (Array.isArray(answer?.connections) ? answer.connections : []).map((c: unknown) => this.toListed(c)).filter(Boolean);
		} catch (error) {
			this.problem = (error as Error).message;
			this.command = undefined;
			return [];
		}
	}

	private toListed(raw: any): Listed | null {
		const id = text(raw?.id);
		const name = text(raw?.name, 60);
		if (!id || !name || !STATES.includes(raw.state) || !ROLES.includes(raw.role)) return null;
		const dns = { domains: texts(raw.dns?.domains), servers: texts(raw.dns?.servers) };
		return {
			id: `${this.manifest.id}:${id}`,
			plugin: this.manifest.id,
			name,
			role: raw.role,
			state: raw.state,
			kind: text(raw.kind, 40) || this.manifest.name,
			server: text(raw.server),
			split: null,
			...(raw.role === 'tunnel' && raw.exclusive === true && { exclusive: true }),
			...(dns.domains.length && dns.servers.length && { dns }),
		};
	}

	private localId = (id: string) => id.slice(this.manifest.id.length + 1);

	/** No time limit, the user may have to log in first. */
	async connect(id: string): Promise<void> {
		await this.request('connect', { id: this.localId(id) });
	}

	async disconnect(id: string): Promise<void> {
		await this.request('disconnect', { id: this.localId(id) }, 20_000);
	}

	async settings(): Promise<Field[]> {
		const fields = await this.request('settings', {}, Plugin.timeout);
		return (Array.isArray(fields) ? fields : []).filter(
			(f) => text(f?.name) && text(f?.label) && FIELDS.includes(f.type) && (f.type !== 'select' || Array.isArray(f.options)),
		);
	}

	async save(values: Record<string, unknown>): Promise<void> {
		await this.request('save', { values }, 20_000);
	}

	private request(method: string, params: object, timeout?: number): Promise<any> {
		return new Promise((resolve, reject) => {
			const child = this.process();
			const id = ++this.requests;
			const timer = timeout && setTimeout(() => {
				this.waiting.delete(id);
				reject(new Error(`The plugin ${this.manifest.name} does not answer.`));
			}, timeout);
			const done = <T>(settle: (value: T) => void) => (value: T) => {
				clearTimeout(timer);
				settle(value);
			};
			this.waiting.set(id, { resolve: done(resolve), reject: done(reject) });
			child.stdin.write(`${JSON.stringify({ id, method, params })}\n`);
		});
	}

	private process(): ChildProcessWithoutNullStreams {
		if (this.child) return this.child;
		if (this.stopped || Date.now() - this.crashed < Plugin.restartDelay) {
			throw new Error(`The plugin ${this.manifest.name} stopped unexpectedly.`);
		}
		const program = path.join(this.folder, this.manifest.run);
		const isScript = /\.[cm]?js$/.test(program);
		const child = spawn(isScript ? process.execPath : program, isScript ? [program] : [], {
			cwd: this.folder,
			env: { ...process.env, OWN_VPN_DATA: this.data, ...(isScript && { ELECTRON_RUN_AS_NODE: '1' }) },
		});
		this.child = child;

		let buffer = '';
		child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
			const lines = (buffer + chunk).split('\n');
			buffer = lines.pop()!;
			if (buffer.length > 1_000_000) child.kill();
			for (const line of lines) if (line.trim()) this.receive(line);
		});
		child.stderr.setEncoding('utf8').on('data', (chunk: string) => console.error(`${this.manifest.id}: ${chunk.trimEnd()}`));
		child.stdin.on('error', () => {}); // it ended, "close" follows
		child.on('error', (error) => console.error(`${this.manifest.id}: ${error.message}`));
		child.on('close', () => {
			this.child = undefined;
			for (const { reject } of this.waiting.values()) reject(new Error(`The plugin ${this.manifest.name} stopped unexpectedly.`));
			this.waiting.clear();
			if (this.stopped) return;
			this.crashed = Date.now();
			this.emit('change');
			setTimeout(() => this.stopped || this.emit('change'), Plugin.restartDelay + 100).unref();
		});
		return child;
	}

	private receive(line: string): void {
		let message: any;
		try {
			message = JSON.parse(line);
		} catch {
			return console.error(`${this.manifest.id}: not a message: ${line.slice(0, 200)}`);
		}
		if (message?.event === 'change') this.emit('change');
		if (message?.event === 'open' && /^https?:\/\//.test(message.url)) this.emit('open', message.url);
		const request = this.waiting.get(message?.id);
		if (!request) return;
		this.waiting.delete(message.id);
		if (message.error) request.reject(new Error(text(message.error, 1000) || 'The plugin reported an error.'));
		else request.resolve(message.result);
	}

	/** Ends the process. The connections stay as they are. */
	async stop(): Promise<void> {
		this.stopped = true;
		const { child } = this;
		if (!child) return;
		const closed = new Promise((resolve) => child.once('close', resolve));
		child.stdin.end();
		const timer = setTimeout(() => child.kill('SIGKILL'), 2000);
		await closed;
		clearTimeout(timer);
	}
}

/** The installed plugins, each in a folder with the name of its id. */
export class Plugins {
	installed: Plugin[] = [];
	private folder: string;
	private data: string;

	constructor(folder: string) {
		this.folder = path.join(folder, 'plugins');
		this.data = path.join(folder, 'plugin-data');
	}

	async load(): Promise<void> {
		const entries = await readdir(this.folder, { withFileTypes: true }).catch(() => []);
		for (const { name } of entries.filter((e) => !e.name.startsWith('.'))) {
			try {
				await this.open(name);
			} catch (error) {
				console.error(`${name}: ${(error as Error).message}`);
			}
		}
	}

	private async open(id: string): Promise<Plugin> {
		const folder = path.join(this.folder, id);
		const manifest = await readManifest(folder);
		if (manifest.id !== id) throw new Error('The folder must have the same name as the id of the plugin.');
		const data = path.join(this.data, id);
		await mkdir(data, { recursive: true, mode: 0o700 });
		const plugin = new Plugin(manifest, folder, data);
		this.installed.push(plugin);
		this.installed.sort((a, b) => a.manifest.name.localeCompare(b.manifest.name));
		return plugin;
	}

	find(id: string): Plugin {
		const plugin = this.installed.find((p) => p.manifest.id === id);
		if (!plugin) throw new Error('This plugin is no longer installed.');
		return plugin;
	}

	/**
	 * Installs a plugin from a .tar.gz file that contains its folder. Replaces an installed version.
	 * Nothing of the plugin runs before the user has confirmed.
	 */
	async install(archive: string, confirm: (plugin: Manifest) => Promise<boolean>, removing: (old: Plugin) => void): Promise<Plugin | null> {
		await mkdir(this.folder, { recursive: true });
		const temp = await mkdtemp(path.join(this.folder, '.new-'));
		try {
			await promisify(execFile)('tar', ['-xzf', archive, '-C', temp]).catch(() => {
				throw new Error('This file is not a plugin.');
			});
			const [name, ...others] = await readdir(temp);
			if (!name || others.length) throw new Error('This file is not a plugin.');
			const manifest = await readManifest(path.join(temp, name));
			if (!(await confirm(manifest))) return null;

			const old = this.installed.find((p) => p.manifest.id === manifest.id);
			if (old) {
				removing(old);
				await this.close(old);
			}
			const target = path.join(this.folder, manifest.id);
			await rm(target, { recursive: true, force: true });
			await rename(path.join(temp, name), target);
			return await this.open(manifest.id);
		} finally {
			await rm(temp, { recursive: true, force: true });
		}
	}

	async remove(id: string): Promise<void> {
		await this.close(this.find(id));
		await rm(path.join(this.folder, id), { recursive: true, force: true });
		await rm(path.join(this.data, id), { recursive: true, force: true });
	}

	private async close(plugin: Plugin): Promise<void> {
		this.installed = this.installed.filter((p) => p !== plugin);
		await plugin.stop();
	}

	/** Tells every plugin about the DNS servers of the others. Returns whether something changed. */
	shareDns(connections: Listed[]): boolean {
		let changed = false;
		for (const plugin of this.installed) {
			const dns = connections.filter((c) => c.dns && c.state === 'on' && c.plugin !== plugin.manifest.id).map((c) => c.dns!);
			if (JSON.stringify(dns) === JSON.stringify(plugin.dns)) continue;
			plugin.dns = dns;
			changed = true;
		}
		return changed;
	}

	async stop(): Promise<void> {
		await Promise.all(this.installed.map((p) => p.stop()));
	}
}
