export type State = 'off' | 'connecting' | 'on' | 'disconnecting';

/**
 * "tunnel": carries all traffic, only one at a time. "network": adds a network, runs next to a tunnel.
 * "filter": changes the traffic of everything else, for example its DNS.
 */
export type Role = 'tunnel' | 'network' | 'filter';

/** Servers that know the names below these domains */
export interface Dns {
	domains: string[];
	servers: string[];
}

export interface Connection {
	id: string;
	role: Role;
	name: string;
	/** Up to three characters shown in front of the name, e.g. "FRA" */
	label: string;
	/** "wireguard" or the name of a NetworkManager VPN plugin, e.g. "openconnect" */
	kind: string;
	server: string;
	state: State;
	/** Only the addresses of the remote network use the VPN. null: defined by the WireGuard config. */
	split: boolean | null;
	/** Protocol of OpenConnect VPNs */
	protocol?: string;
	/** Bytes since connecting, only known for WireGuard */
	traffic?: { received: number; sent: number };
	/** The tunnel is up, but the server does not answer */
	silent?: boolean;
	/** Id of the plugin that provides this connection */
	plugin?: string;
	/** Only for tunnels: networks may not run next to it, for example because they would reveal who the user is. */
	exclusive?: boolean;
	/** How a WireGuard VPN is used. The user can change all of it. */
	options?: WireGuardOptions;
	/** WireGuard currently runs over HTTPS */
	https?: boolean;
	/** Other plugins are told about it while this is connected */
	dns?: Dns;
}

export interface WireGuardOptions {
	/** "network" runs next to a tunnel and only reaches the addresses in "networks", for example at home. */
	role: 'tunnel' | 'network';
	/** Like 192.168.178.0/24 */
	networks: string[];
	/** Domains that the DNS servers of this network know */
	domains: string[];
	/** Id of the VPN that carries the packets of this one, empty if there is none */
	via: string;
	/** "auto": only if the server cannot be reached directly */
	https: 'never' | 'auto' | 'always';
	/** Address of the server for HTTPS, including its secret path */
	httpsUrl: string;
}

export interface KillSwitch {
	/** "connected": from connecting until the user disconnects. "always": no internet without a VPN. */
	mode: 'off' | 'connected' | 'always';
	/** Devices in the local network can still be reached */
	lan: boolean;
}

/** A network that the computer can be in, like the Wi-Fi at home */
export interface Network {
	/** How it is recognized: by the saved Wi-Fi, by the hardware address of the router, or by the connection. Empty if unknown. */
	id: string;
	name: string;
	/** Wi-Fi without a password, which anyone can imitate */
	open?: boolean;
}

/** Connects to a VPN in all networks that the user does not trust */
export interface Auto {
	/** Id of the VPN, empty if this is off */
	vpn: string;
	trusted: Network[];
	/** Start the app when the user logs in */
	autostart: boolean;
}

/**
 * "automatic": connected by itself. "trusted": not necessary here. "paused": the user disconnected.
 * "portal": waits until the user has logged in to the network. "retry", "failed": it did not work, with or without another attempt.
 */
export type AutoStatus = 'automatic' | 'trusted' | 'paused' | 'portal' | 'retry' | 'failed';

export interface PluginInfo {
	id: string;
	name: string;
	version: string;
	description: string;
	/** Why it does not work at the moment, and a command that fixes it */
	problem?: string;
	command?: string;
}

/** Part of the settings form of a plugin */
export type Field = { name: string; label: string; hint?: string } & (
	| { type: 'text' | 'textarea'; value: string; placeholder?: string }
	| { type: 'checkbox'; value: boolean }
	| { type: 'select'; value: string; options: { value: string; label: string }[] }
);

export interface Snapshot {
	connections: Connection[];
	plugins: PluginInfo[];
	/** "active": it blocks everything that does not use a VPN right now. */
	killSwitch: KillSwitch & { active: boolean };
	/** "networks" are the ones that the computer is in right now. */
	auto: Auto & { networks: Network[]; status?: AutoStatus; error?: string };
	/** Set if NetworkManager cannot be reached */
	problem?: string;
}

export interface PickedFile {
	path: string;
	name: string;
	type: 'wireguard' | 'openvpn';
}

export interface OpenConnect {
	name: string;
	server: string;
	protocol: string;
}

export interface Changes {
	name: string;
	label: string;
	split?: boolean;
	server?: string;
	protocol?: string;
	options?: WireGuardOptions;
}

/** Everything the window can ask the main process to do. */
export interface Api {
	snapshot(): Promise<Snapshot>;
	onSnapshot(listener: (snapshot: Snapshot) => void): void;
	connect(id: string): Promise<void>;
	/** Without an id: the current tunnel */
	disconnect(id?: string): Promise<void>;
	pickFile(): Promise<PickedFile | null>;
	importFile(file: PickedFile): Promise<string[]>;
	importText(name: string, text: string): Promise<string[]>;
	addOpenConnect(vpn: OpenConnect): Promise<void>;
	change(id: string, changes: Changes): Promise<void>;
	remove(id: string): Promise<void>;
	setKillSwitch(killSwitch: KillSwitch): Promise<void>;
	setAuto(auto: Auto): Promise<void>;
	/** Returns the id of the new plugin, or null if the user cancelled */
	installPlugin(): Promise<string | null>;
	removePlugin(id: string): Promise<void>;
	pluginSettings(id: string): Promise<Field[]>;
	savePlugin(id: string, values: Record<string, string | boolean>): Promise<void>;
}
