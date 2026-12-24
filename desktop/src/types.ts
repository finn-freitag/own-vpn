export type State = 'off' | 'connecting' | 'on' | 'disconnecting';

export interface Connection {
	uuid: string;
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
}

export interface Snapshot {
	connections: Connection[];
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
	connect(uuid: string): Promise<void>;
	disconnect(): Promise<void>;
	pickFile(): Promise<PickedFile | null>;
	importFile(file: PickedFile): Promise<string[]>;
	importText(name: string, text: string): Promise<string[]>;
	addOpenConnect(vpn: OpenConnect): Promise<void>;
	change(uuid: string, changes: Changes): Promise<void>;
	remove(uuid: string): Promise<void>;
}
