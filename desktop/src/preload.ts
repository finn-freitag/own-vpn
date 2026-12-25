import { contextBridge, ipcRenderer } from 'electron';
import type { Api, Snapshot } from './types.ts';

const invoke = (channel: string) => async (...args: unknown[]) => {
	const { value, error } = await ipcRenderer.invoke(channel, ...args);
	if (error) throw new Error(error);
	return value;
};

const api = {
	snapshot: invoke('snapshot'),
	onSnapshot: (listener: (snapshot: Snapshot) => void) => {
		ipcRenderer.on('snapshot', (_event, snapshot) => listener(snapshot));
	},
	connect: invoke('connect'),
	disconnect: invoke('disconnect'),
	pickFile: invoke('pickFile'),
	importFile: invoke('importFile'),
	importText: invoke('importText'),
	addOpenConnect: invoke('addOpenConnect'),
	change: invoke('change'),
	remove: invoke('remove'),
	setKillSwitch: invoke('setKillSwitch'),
	setAuto: invoke('setAuto'),
	installPlugin: invoke('installPlugin'),
	removePlugin: invoke('removePlugin'),
	pluginSettings: invoke('pluginSettings'),
	savePlugin: invoke('savePlugin'),
} as Api;

contextBridge.exposeInMainWorld('vpn', api);
