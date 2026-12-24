import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { KillSwitch, WireGuardOptions } from './types.ts';

interface Stored {
	killSwitch: KillSwitch;
	/** What the user changed, by the id of the connection */
	connections: Record<string, Partial<WireGuardOptions>>;
	/** Latest known addresses of VPN servers. While the kill switch blocks everything, names cannot be looked up. */
	addresses: Record<string, string>;
}

/** Settings that NetworkManager has no place for */
export class Settings {
	killSwitch: KillSwitch = { mode: 'off', lan: true };
	connections: Stored['connections'] = {};
	addresses: Stored['addresses'] = {};
	private file: string;
	private writing: Promise<void> = Promise.resolve();

	constructor(file: string) {
		this.file = file;
	}

	async load(): Promise<void> {
		try {
			const stored = JSON.parse(await readFile(this.file, 'utf8')) as Partial<Stored>;
			this.killSwitch = { ...this.killSwitch, ...stored.killSwitch };
			this.connections = { ...stored.connections };
			this.addresses = { ...stored.addresses };
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== 'ENOENT') console.error(`${this.file}: ${(error as Error).message}`);
		}
	}

	/** The file is private, because the HTTPS addresses contain a secret. */
	save(): Promise<void> {
		const { killSwitch, connections, addresses } = this;
		this.writing = this.writing.catch(() => {}).then(async () => {
			await mkdir(path.dirname(this.file), { recursive: true });
			await writeFile(`${this.file}.tmp`, JSON.stringify({ killSwitch, connections, addresses }, null, '\t'), { mode: 0o600 });
			await rename(`${this.file}.tmp`, this.file);
		});
		return this.writing;
	}
}
