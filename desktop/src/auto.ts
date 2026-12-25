import type { AutoStatus, Network } from './types.ts';
import type { Listed } from './switcher.ts';

/** A network that the computer is in right now */
export interface Joined extends Network {
	/** Changes every time the computer joins the network */
	path: string;
	/** It is not known yet which network this is */
	pending?: boolean;
}

export interface Host {
	networks(): Promise<Joined[]>;
	/** Whether the network wants the user to log in on a website first */
	portal(): Promise<boolean>;
	list(): Promise<Listed[]>;
	connect(id: string): Promise<void>;
	disconnect(): Promise<void>;
	/** "keep": a VPN also stays on in trusted networks. */
	options(): { vpn: string; trusted: Network[]; keep: boolean };
	/** When something outside of the app ended a connection on behalf of the user, like the applet of the desktop */
	endedByUser(): number;
	notify(text: string): void;
}

/** Seconds until the next attempt */
const DELAYS = [5, 15, 30, 60];
/** ms until the next check whether the user has logged in to the network */
const PORTAL_DELAY = 10_000;

export const isTrusted = (network: Joined, trusted: Network[]) => !!network.id && trusted.some((t) => t.id === network.id);

/**
 * Connects to a VPN when the computer joins a network that the user does not trust.
 *
 * The user always wins: if they disconnect, nothing happens until the computer joins a network again. In a trusted
 * network, only a VPN that was started here ends.
 */
export class AutoConnect {
	status?: AutoStatus;
	/** Why the latest attempt failed */
	error?: string;
	private host: Host;
	private changed: () => void;
	private known = new Set<string>();
	/** The user disconnected in this network */
	private paused = false;
	/** The VPN that was started here */
	private started = '';
	private wasOn = false;
	private failures = 0;
	private next = 0;
	private timer?: NodeJS.Timeout;
	/** Actions of the user that are running */
	private holds = 0;
	/** Counts them */
	private actions = 0;
	private running?: Promise<void>;
	private again = false;
	/** The next check treats the networks as new */
	private fresh = false;

	/** Calls the listener whenever the status has changed. */
	constructor(host: Host, changed = () => {}) {
		this.host = host;
		this.changed = changed;
	}

	/** Has to be called whenever something about the networks or connections may have changed. */
	check(): Promise<void> {
		this.again = true;
		this.running ??= (async () => {
			while (this.again) {
				this.again = false;
				await this.evaluate().catch((error) => console.error(error));
			}
		})().finally(() => (this.running = undefined));
		return this.running;
	}

	/** Changed settings apply at once, like in a network that was just joined. */
	restart(): Promise<void> {
		this.fresh = true;
		return this.check();
	}

	/** Runs something that the user asked for. Nothing connects by itself meanwhile. */
	async hold<T>(action: () => Promise<T>, effect?: 'connect' | 'disconnect'): Promise<T> {
		this.holds++;
		this.actions++;
		// Already now, because an attempt that is running ends with an error when the user disconnects.
		if (effect) {
			this.started = '';
			this.paused = effect === 'disconnect';
		}
		try {
			return await action();
		} finally {
			this.holds--;
			this.wasOn = false;
			void this.check();
		}
	}

	stop(): void {
		clearTimeout(this.timer);
		this.holds = Infinity;
	}

	private async evaluate(): Promise<void> {
		clearTimeout(this.timer);
		const { vpn, trusted, keep } = this.host.options();
		if (this.holds) return;
		// The user may do something while this waits for an answer. What is known here is outdated then.
		const { actions } = this;
		const interrupted = () => this.holds > 0 || this.actions !== actions;
		if (this.fresh) this.known.clear();
		this.fresh = false;
		if (!vpn) return this.show();

		const networks = await this.host.networks().catch((error) => {
			this.known.clear(); // NetworkManager ended, and it counts from the beginning when it starts again
			throw error;
		});
		if (networks.some((n) => !this.known.has(n.path))) {
			this.paused = this.wasOn = false;
			this.failures = this.next = 0;
		}
		this.known = new Set(networks.map((n) => n.path));
		if (!networks.length) return this.show();
		if (networks.some((n) => n.pending)) return;

		const tunnels = (await this.host.list()).filter((c) => c.role === 'tunnel');
		if (interrupted()) return;
		const target = tunnels.find((c) => c.id === vpn);
		const current = tunnels.find((c) => c.state !== 'off');
		if (!target) return this.show();
		// With several networks, for example cable and Wi-Fi, any of them may carry the traffic.
		if (networks.every((n) => isTrusted(n, trusted))) {
			if (current?.state === 'on' && current.id === this.started && !keep) {
				this.started = '';
				await this.host.disconnect();
			}
			return this.show(current ? undefined : 'trusted');
		}
		if (current) {
			this.wasOn = true;
			return this.show(current.id === this.started ? 'automatic' : undefined);
		}
		if (this.wasOn && Date.now() - this.host.endedByUser() < 5000) this.paused = true;
		this.wasOn = false;
		if (this.paused) return this.show('paused');
		// The website for the login does not open while a VPN is on.
		const portal = await this.host.portal();
		if (interrupted()) return;
		if (portal) {
			if (this.status !== 'portal') this.host.notify(`This network wants you to log in first. ${target.name} connects after that.`);
			// The system may check only every few minutes.
			this.timer = setTimeout(() => void this.check(), PORTAL_DELAY);
			return this.show('portal');
		}
		// VPNs with a login would ask for the password again and again.
		const retry = target.split === null;
		if (this.failures && !retry) return this.show('failed', this.error);
		const wait = this.next - Date.now();
		if (wait > 0) {
			this.timer = setTimeout(() => void this.check(), wait);
			return this.show('retry', this.error);
		}

		if (interrupted()) return;
		this.started = vpn;
		this.show('automatic');
		try {
			await this.host.connect(vpn);
			this.failures = 0;
		} catch (error) {
			// The user disconnected or chose another VPN meanwhile.
			if (this.holds || this.started !== vpn) return;
			this.started = '';
			this.next = Date.now() + DELAYS[Math.min(this.failures, DELAYS.length - 1)]! * 1000;
			this.show(retry ? 'retry' : 'failed', (error as Error).message);
			// The first attempt can be too early, right after joining.
			if (++this.failures === (retry ? 2 : 1)) this.host.notify(`${target.name} could not connect in this network. ${this.error}`);
		}
		this.again = true;
	}

	private show(status?: AutoStatus, error?: string): void {
		if (this.status === status && this.error === error) return;
		this.status = status;
		this.error = error;
		this.changed();
	}
}
