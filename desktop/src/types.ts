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
	/** Other plugins are told about it while this is connected */
	dns?: Dns;
}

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
	/** Returns the id of the new plugin, or null if the user cancelled */
	installPlugin(): Promise<string | null>;
	removePlugin(id: string): Promise<void>;
	pluginSettings(id: string): Promise<Field[]>;
	savePlugin(id: string, values: Record<string, string | boolean>): Promise<void>;
}
