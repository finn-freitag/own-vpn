import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

/** Starts the app when the user logs in, the way all Linux desktops support it: with a file in ~/.config/autostart. */
export class Autostart {
	private file: string;
	private command: string[];

	constructor(folder: string, command: string[]) {
		this.file = path.join(folder, 'autostart', 'own-vpn.desktop');
		this.command = command;
	}

	async enabled(): Promise<boolean> {
		const text = await this.read();
		// Desktops switch entries off with these keys instead of deleting them.
		return !!text && !/^(Hidden=true|X-GNOME-Autostart-enabled=false)\s*$/m.test(text);
	}

	async set(enabled: boolean): Promise<void> {
		if (enabled === (await this.enabled())) return;
		if (!enabled) return rm(this.file, { force: true });
		await this.write();
	}

	/** The app may be somewhere else since the last start, for example after an update. */
	async update(): Promise<void> {
		if ((await this.enabled()) && (await this.read()) !== this.content()) await this.write();
	}

	private read(): Promise<string> {
		return readFile(this.file, 'utf8').catch(() => '');
	}

	private async write(): Promise<void> {
		await mkdir(path.dirname(this.file), { recursive: true });
		await writeFile(this.file, this.content());
	}

	private content(): string {
		return `[Desktop Entry]\nType=Application\nName=Own VPN\nExec=${this.command.map(quote).join(' ')}\nX-GNOME-Autostart-enabled=true\n`;
	}
}

/** Quotes for the program itself, and then for the file, see the Desktop Entry Specification */
const quote = (argument: string) => `"${argument.replace(/["`$\\]/g, '\\$&').replaceAll('\\', '\\\\').replaceAll('%', '%%')}"`;
