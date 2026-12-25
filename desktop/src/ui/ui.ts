import type { Api, AutoStatus, Connection, Field, KillSwitch, Network, PickedFile, PluginInfo, Snapshot, WireGuardOptions } from '../types.ts';

declare global {
	interface Window {
		vpn: Api;
	}
}

const { vpn } = window;
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

const KINDS: Record<string, string> = { wireguard: 'WireGuard', openvpn: 'OpenVPN', openconnect: 'OpenConnect' };
const PROTOCOLS: Record<string, string> = {
	anyconnect: 'Cisco AnyConnect (Secure Client)',
	gp: 'Palo Alto GlobalProtect',
	pulse: 'Pulse / Ivanti Connect Secure',
	nc: 'Juniper Network Connect',
	f5: 'F5 BIG-IP',
	fortinet: 'Fortinet FortiGate',
	array: 'Array Networks',
};

let snapshot: Snapshot = { connections: [], plugins: [], killSwitch: { mode: 'off', lan: true, active: false }, auto: { vpn: '', trusted: [], autostart: false, networks: [] } };

// ---- Main view ----

function bytes(n: number): string {
	const units = ['B', 'KB', 'MB', 'GB', 'TB'];
	let unit = 0;
	while (n >= 1000 && unit < units.length - 1) {
		n /= 1000;
		unit++;
	}
	return `${unit && n < 100 ? n.toFixed(1) : Math.round(n)} ${units[unit]}`;
}

const STATE_TEXT = { off: '', connecting: 'Connecting…', on: 'Connected', disconnecting: 'Disconnecting…' };

/** Why nothing is connected although a VPN is supposed to connect automatically */
function autoText(status: AutoStatus | undefined, name: string, error = ''): string {
	switch (status) {
		case 'trusted': return `You trust this network, so ${name} does not connect automatically.`;
		case 'paused': return `${name} connects automatically when you join a network again.`;
		case 'portal': return `Log in to this network first. ${name} connects after that.`;
		case 'retry': return `${error} Trying again soon.`.trim();
		case 'failed': return error;
		default: return '';
	}
}

function render(): void {
	const { connections, problem, killSwitch, auto } = snapshot;
	const tunnels = connections.filter((c) => c.role === 'tunnel');
	const networks = connections.filter((c) => c.role === 'network');
	const active = tunnels.filter((c) => c.state !== 'off');
	const joined = networks.filter((c) => c.state === 'on');
	const current = active.find((c) => c.state === 'on') ?? active[0];

	let headline = 'Not connected';
	let detail = tunnels.length ? 'Choose a VPN to connect.' : '';
	const automatic = find(auto.vpn);
	if (automatic) detail = autoText(auto.status, automatic.name, auto.error) || detail;
	const blocked = killSwitch.active && !current;
	const extras: string[] = [];
	if (problem) {
		headline = 'Not available';
		detail = problem;
	} else if (current?.state === 'on') {
		headline = active.length > 1 ? `Connected to ${active.length} VPNs` : current.name;
		detail = 'Connected';
		if (current.silent) detail = 'The server does not answer. Check that it is running and reachable.';
		else if (current.traffic) detail += ` · ↓ ${bytes(current.traffic.received)} · ↑ ${bytes(current.traffic.sent)}`;
		const first = current.options?.role === 'tunnel' && find(current.options.via);
		if (first) extras.push(`Through ${first.name}`);
		if (current.https) extras.push('Over HTTPS');
		if (auto.status === 'automatic') extras.push('Automatic');
		if (killSwitch.active) extras.push('Kill switch on');
		else if (killSwitch.mode !== 'off') extras.push('Without kill switch');
	} else if (current) {
		headline = current.name;
		detail = STATE_TEXT[current.state];
	} else if (blocked) {
		headline = 'Blocked';
		detail = killSwitch.mode === 'always'
			? 'The kill switch blocks the internet without a VPN.'
			: 'The VPN ended, so the kill switch blocks the internet. Connect again, or unblock it.';
	} else if (joined.length) {
		headline = joined.map((c) => c.name).join(', ');
		detail = 'Connected. Everything else uses your normal connection.';
	}
	setText($('headline'), headline);
	setText($('detail'), detail);
	setText($('extras'), extras.join(' · '));
	$('extras').hidden = !extras.length;
	$('status').className = current?.state === 'on' ? (current.silent ? 'silent' : 'on') : blocked ? 'silent' : '';
	$('disconnect').hidden = !current && !(blocked && killSwitch.mode !== 'always');
	$('disconnect').textContent = blocked ? 'Unblock' : current?.state === 'connecting' ? 'Cancel' : 'Disconnect';
	$('empty').hidden = tunnels.length > 0 || !!problem;
	$<HTMLButtonElement>('add').disabled = !!problem;
	renderList($('list'), tunnels);
	renderList($('network-list'), networks);
	$('networks').hidden = !networks.length;
	const filters = connections.filter((c) => c.role === 'filter');
	renderList($('filter-list'), filters);
	$('filters').hidden = !filters.length;
	renderPlugins();
}

function setText(element: Element, text: string): void {
	if (element.textContent !== text) element.textContent = text;
}

/** Reuses the existing elements, so that focus and clicks survive an update. */
function renderList(list: HTMLElement, connections: Connection[]): void {
	const old = new Map([...list.children].map((li) => [(li as HTMLElement).dataset.id, li as HTMLElement]));
	connections.forEach((c, index) => {
		let li = old.get(c.id);
		old.delete(c.id);
		if (!li) {
			li = ($<HTMLTemplateElement>('item').content.cloneNode(true) as DocumentFragment).querySelector('li')!;
			li.dataset.id = c.id;
			li.querySelector('.connection')!.addEventListener('click', () => void toggle(c.id));
			li.querySelector('.edit')!.addEventListener('click', () => (c.plugin ? openPlugin(c.plugin) : openEdit(c.id)));
		}
		if (list.children[index] !== li) list.insertBefore(li, list.children[index] ?? null);
		li.className = c.state;
		setText(li.querySelector('.label')!, c.label);
		setText(li.querySelector('.name')!, c.name);
		setText(li.querySelector('.sub')!, [KINDS[c.kind] ?? c.kind, c.server].filter(Boolean).join(' · '));
		setText(li.querySelector('.state')!, c.role === 'filter' && c.state === 'on' ? 'On' : STATE_TEXT[c.state]);
		li.querySelector('.connection')!.setAttribute('aria-pressed', String(c.state === 'on'));
		li.querySelector('.edit')!.setAttribute('aria-label', `Edit ${c.name}`);
	});
	for (const li of old.values()) li.remove();
}

const find = (id: string) => snapshot.connections.find((c) => c.id === id);

function notice(id: 'error' | 'info', text: string): void {
	$(id).textContent = text;
	$(id).hidden = !text;
}

async function toggle(id: string): Promise<void> {
	const off = find(id)?.state === 'off';
	await attempt(() => (off ? vpn.connect(id) : vpn.disconnect(id)));
}

async function attempt(action: () => Promise<void>): Promise<void> {
	notice('error', '');
	notice('info', '');
	try {
		await action();
	} catch (error) {
		notice('error', (error as Error).message);
	}
}

$('disconnect').addEventListener('click', () => void attempt(() => vpn.disconnect()));

// ---- Dialogs ----

const addDialog = $<HTMLDialogElement>('add-dialog');
const editDialog = $<HTMLDialogElement>('edit-dialog');

const field = <T extends HTMLElement = HTMLInputElement>(form: HTMLFormElement, name: string) =>
	form.elements.namedItem(name) as unknown as T;

for (const select of document.querySelectorAll<HTMLSelectElement>('select[name=protocol]')) {
	for (const [value, text] of Object.entries(PROTOCOLS)) select.add(new Option(text, value));
}
for (const button of document.querySelectorAll('[data-close]')) {
	button.addEventListener('click', () => button.closest('dialog')!.close());
}

function formError(form: HTMLElement, text: string): void {
	const element = form.querySelector<HTMLElement>('.form-error')!;
	element.textContent = text;
	element.hidden = !text;
}

/** Runs the action when the form is submitted. Closes the dialog on success, shows the error otherwise. */
function onSubmit(id: string, action: (form: HTMLFormElement) => Promise<void>): void {
	const form = $<HTMLFormElement>(id);
	form.addEventListener('submit', async (event) => {
		event.preventDefault();
		const button = form.querySelector<HTMLButtonElement>('.buttons .primary')!;
		button.disabled = true;
		formError(form, '');
		try {
			await action(form);
			form.closest('dialog')!.close();
		} catch (error) {
			formError(form, (error as Error).message);
		} finally {
			button.disabled = false;
		}
	});
}

let picked: PickedFile | null = null;

function setPicked(file: PickedFile | null): void {
	picked = file;
	$('picked').textContent = file?.path ?? '';
	$('paste-field').hidden = !!file;
}

function selectTab(name: 'config' | 'login'): void {
	for (const tab of ['config', 'login']) {
		$(`tab-${tab}`).setAttribute('aria-selected', String(tab === name));
		$(`form-${tab}`).hidden = tab !== name;
	}
}
$('tab-config').addEventListener('click', () => selectTab('config'));
$('tab-login').addEventListener('click', () => selectTab('login'));

$('add').addEventListener('click', () => {
	for (const id of ['form-config', 'form-login']) {
		$<HTMLFormElement>(id).reset();
		formError($<HTMLFormElement>(id), '');
	}
	setPicked(null);
	selectTab('config');
	addDialog.showModal();
});
// Pasted configurations contain private keys, do not keep them around.
addDialog.addEventListener('close', () => $<HTMLFormElement>('form-config').reset());

$('pick').addEventListener('click', async () => {
	const form = $<HTMLFormElement>('form-config');
	formError(form, '');
	try {
		const file = await vpn.pickFile();
		if (!file) return;
		setPicked(file);
		if (!field(form, 'name').value) field(form, 'name').value = file.name;
		field(form, 'name').focus();
	} catch (error) {
		formError(form, (error as Error).message);
	}
});

onSubmit('form-config', async (form) => {
	const name = field(form, 'name').value;
	const text = field(form, 'text').value;
	if (!picked && !text.trim()) throw new Error('Choose a file or paste a configuration.');
	const warnings = await (picked ? vpn.importFile({ ...picked, name }) : vpn.importText(name, text));
	notice('info', warnings.join(' '));
});

onSubmit('form-login', async (form) => {
	await vpn.addOpenConnect({
		name: field(form, 'name').value,
		server: field(form, 'server').value,
		protocol: field(form, 'protocol').value,
	});
});

let edited = '';

/** Shows only the fields that matter for the current choice. */
function showOptions(): void {
	const form = $<HTMLFormElement>('form-edit');
	const network = field(form, 'role').value === 'network';
	$('network-fields').hidden = !network;
	$('via-field').hidden = network || field<HTMLSelectElement>(form, 'via').options.length < 2;
	$('https-field').hidden = field(form, 'https').value === 'never';
}
for (const name of ['role', 'https']) field($<HTMLFormElement>('form-edit'), name).addEventListener('change', showOptions);

function openEdit(id: string): void {
	const connection = find(id);
	if (!connection) return;
	edited = id;
	const form = $<HTMLFormElement>('form-edit');
	formError(form, '');
	field(form, 'name').value = connection.name;
	field(form, 'label').value = connection.label;
	field(form, 'split').checked = !!connection.split;
	field(form, 'server').value = connection.server;
	field(form, 'protocol').value = connection.protocol ?? '';
	const { options } = connection;
	$('wireguard-fields').hidden = !options;
	if (options) {
		const via = field<HTMLSelectElement>(form, 'via');
		const others = snapshot.connections.filter((c) => c.options?.role === 'tunnel' && c.id !== id);
		via.replaceChildren(new Option('Nothing, directly', ''), ...others.map((c) => new Option(c.name, c.id)));
		via.value = others.some((c) => c.id === options.via) ? options.via : '';
		field(form, 'role').value = options.role;
		field(form, 'networks').value = options.networks.join(', ');
		field(form, 'domains').value = options.domains.join(', ');
		field(form, 'https').value = options.https;
		field(form, 'httpsUrl').value = options.httpsUrl;
		showOptions();
	}
	$('login-fields').hidden = connection.kind !== 'openconnect';
	$('split-field').hidden = connection.split === null;
	$('reconnect-hint').hidden = connection.state === 'off' || (connection.split === null && !options);
	$('remove').textContent = 'Remove';
	editDialog.showModal();
}

onSubmit('form-edit', async (form) => {
	const connection = find(edited);
	if (!connection) throw new Error('This connection no longer exists.');
	await vpn.change(edited, {
		name: field(form, 'name').value,
		label: field(form, 'label').value,
		...(connection.split !== null && { split: field(form, 'split').checked }),
		...(connection.kind === 'openconnect' && {
			server: field(form, 'server').value,
			protocol: field(form, 'protocol').value,
		}),
		...(connection.options && {
			options: {
				role: field(form, 'role').value as WireGuardOptions['role'],
				networks: [field(form, 'networks').value],
				domains: [field(form, 'domains').value],
				via: field(form, 'via').value,
				https: field(form, 'https').value as WireGuardOptions['https'],
				httpsUrl: field(form, 'httpsUrl').value,
			},
		}),
	});
});

$('remove').addEventListener('click', async () => {
	const button = $('remove');
	if (button.textContent === 'Remove') {
		button.textContent = 'Really remove?';
		return;
	}
	try {
		await vpn.remove(edited);
		editDialog.close();
	} catch (error) {
		formError($<HTMLFormElement>('form-edit'), (error as Error).message);
	}
});

// ---- Settings ----

const MODES: Record<KillSwitch['mode'], string> = {
	off: 'If the VPN fails, and for a moment while switching, your computer uses the normal internet connection.',
	connected: 'If the VPN fails, and while switching, nothing gets out until it works again or you disconnect.',
	always: 'There is no internet without a VPN, also after a restart as soon as you have logged in. Login pages of public Wi-Fi do not open either.',
};
const settingsForm = $<HTMLFormElement>('form-settings');

function showMode(): void {
	const mode = field(settingsForm, 'mode').value as KillSwitch['mode'];
	setText($('mode-hint'), MODES[mode]);
	const vpnChosen = !!field(settingsForm, 'vpn').value;
	setText($('auto-hint'), vpnChosen
		? `When you join a network that you do not trust. The app has to run for that.${mode === 'always' ? ' In trusted networks, the kill switch still blocks the internet until you connect.' : ''}`
		: 'Can protect you in public Wi-Fi, and leave you alone at home.');
	$('trusted').hidden = !vpnChosen;
	$('lan-field').hidden = $('kill-switch-hint').hidden = mode === 'off';
}
field(settingsForm, 'mode').addEventListener('change', showMode);
field(settingsForm, 'vpn').addEventListener('change', () => {
	if (field(settingsForm, 'vpn').value) field(settingsForm, 'autostart').checked = true; // it does not work otherwise
	showMode();
});

/** The networks that can be trusted: the current ones, and those that already are */
let offered: Network[] = [];

function showNetworks(): void {
	const { trusted, networks } = snapshot.auto;
	// The computer may join a network while the dialog is open. What was ticked stays.
	const chosen = new Map(offered.map((n, i) => [n.id, field(settingsForm, `network${i}`).checked]));
	const current = networks.filter((n) => n.id);
	const before = offered.filter((o) => chosen.get(o.id) && !trusted.some((t) => t.id === o.id));
	offered = [...current, ...[...trusted, ...before].filter((t) => !current.some((n) => n.id === t.id))];
	$('no-networks').hidden = offered.length > 0;
	$('trusted-list').replaceChildren(...offered.map((network, i) => {
		const isCurrent = i < current.length;
		const hint = [isCurrent && 'You are here now.', network.open && 'It has no password, so anyone can imitate it.'].filter(Boolean).join(' ');
		return toElement({ name: `network${i}`, type: 'checkbox', label: network.name, value: chosen.get(network.id) ?? trusted.some((t) => t.id === network.id), hint });
	}));
}

$('settings').addEventListener('click', () => {
	formError(settingsForm, '');
	field(settingsForm, 'mode').value = snapshot.killSwitch.mode;
	field(settingsForm, 'lan').checked = snapshot.killSwitch.lan;
	const { auto, connections } = snapshot;
	const tunnels = connections.filter((c) => c.role === 'tunnel');
	field<HTMLSelectElement>(settingsForm, 'vpn').replaceChildren(new Option('Never', ''), ...tunnels.map((c) => new Option(c.name, c.id)));
	field(settingsForm, 'vpn').value = tunnels.some((c) => c.id === auto.vpn) ? auto.vpn : '';
	field(settingsForm, 'autostart').checked = auto.autostart;
	offered = [];
	showNetworks();
	showMode();
	$<HTMLDialogElement>('settings-dialog').showModal();
});

onSubmit('form-settings', async (form) => {
	await vpn.setKillSwitch({ mode: field(form, 'mode').value as KillSwitch['mode'], lan: field(form, 'lan').checked });
	await vpn.setAuto({
		vpn: field(form, 'vpn').value,
		trusted: offered.filter((_, i) => field(form, `network${i}`).checked),
		autostart: field(form, 'autostart').checked,
	});
});

// ---- Plugins ----

const pluginsDialog = $<HTMLDialogElement>('plugins-dialog');
const pluginDialog = $<HTMLDialogElement>('plugin-dialog');
const pluginForm = $<HTMLFormElement>('form-plugin');
/** The plugin in the dialog, and the problem it had when its form was loaded */
let shown: { id: string; problem?: string } | undefined;
let fields: Field[] = [];

function renderPlugins(): void {
	const { plugins } = snapshot;
	$('no-plugins').hidden = plugins.length > 0;
	const list = $('plugin-list');
	const old = new Map([...list.children].map((li) => [(li as HTMLElement).dataset.id, li as HTMLElement]));
	for (const plugin of plugins) {
		const li = old.get(plugin.id) ?? ($<HTMLTemplateElement>('plugin-item').content.cloneNode(true) as DocumentFragment).querySelector('li')!;
		if (!old.delete(plugin.id)) {
			li.dataset.id = plugin.id;
			li.querySelector('button')!.addEventListener('click', () => openPlugin(plugin.id));
			list.append(li);
		}
		li.className = plugin.problem ? 'problem' : '';
		setText(li.querySelector('.name')!, plugin.name);
		setText(li.querySelector('.sub')!, plugin.description);
		setText(li.querySelector('.state')!, plugin.problem ? 'Needs attention' : plugin.version);
	}
	for (const li of old.values()) li.remove();

	const plugin = plugins.find((p) => p.id === shown?.id);
	if (!pluginDialog.open || !shown) return;
	if (!plugin) return pluginDialog.close();
	renderProblem(plugin);
	if (plugin.problem !== shown.problem) void loadFields(plugin);
}

function renderProblem({ problem, command }: PluginInfo): void {
	$('plugin-problem').hidden = !problem;
	setText($('plugin-problem').querySelector('p')!, problem ?? '');
	$('plugin-problem').querySelector<HTMLElement>('.command')!.hidden = !command;
	setText($('plugin-problem').querySelector('code')!, command ?? '');
}

function openPlugin(id: string): void {
	const plugin = snapshot.plugins.find((p) => p.id === id);
	if (!plugin) return;
	if (pluginsDialog.open) pluginsDialog.close();
	setText($('plugin-title'), plugin.name);
	setText($('plugin-description'), `${plugin.description} Version ${plugin.version}.`);
	$('remove-plugin').textContent = 'Remove';
	renderProblem(plugin);
	void loadFields(plugin);
	pluginDialog.showModal();
}

/** The app draws the forms, plugins only describe them. */
async function loadFields({ id, problem }: PluginInfo): Promise<void> {
	const current = (shown = { id, problem });
	formError(pluginForm, '');
	showFields([]);
	if (problem) return;
	try {
		const loaded = await vpn.pluginSettings(id);
		if (shown === current) showFields(loaded);
	} catch (error) {
		if (shown === current) formError(pluginForm, (error as Error).message);
	}
}

function showFields(next: Field[]): void {
	fields = next;
	pluginForm.querySelector<HTMLElement>('.primary')!.hidden = !fields.length;
	$('plugin-fields').replaceChildren(...fields.map(toElement));
}

function toElement(f: Field): HTMLElement {
	const label = document.createElement('label');
	label.className = f.type === 'checkbox' ? 'check' : 'field';
	const input = document.createElement(f.type === 'select' || f.type === 'textarea' ? f.type : 'input');
	input.name = f.name;
	if (f.type === 'checkbox') {
		(input as HTMLInputElement).type = 'checkbox';
		(input as HTMLInputElement).checked = !!f.value;
	} else if (f.type === 'select') {
		for (const option of f.options) (input as HTMLSelectElement).add(new Option(String(option.label), String(option.value)));
		input.value = String(f.value);
	} else {
		input.value = String(f.value ?? '');
		(input as HTMLInputElement | HTMLTextAreaElement).placeholder = String(f.placeholder ?? '');
		input.spellcheck = false;
		if (f.type === 'textarea') (input as HTMLTextAreaElement).rows = 3;
	}
	const text = document.createElement('span');
	text.textContent = f.label;
	const hint = document.createElement('small');
	hint.textContent = f.hint ?? '';
	if (f.type === 'checkbox') {
		text.append(hint);
		label.append(input, text);
	} else label.append(text, input, hint);
	return label;
}

onSubmit('form-plugin', async (form) => {
	await vpn.savePlugin(shown!.id, Object.fromEntries(fields.map((f) => {
		const input = field(form, f.name);
		return [f.name, f.type === 'checkbox' ? input.checked : input.value];
	})));
});

$('plugins').addEventListener('click', () => {
	formError(pluginsDialog, '');
	pluginsDialog.showModal();
});

$('install').addEventListener('click', async () => {
	formError(pluginsDialog, '');
	try {
		const id = await vpn.installPlugin();
		if (!id) return;
		update(await vpn.snapshot());
		openPlugin(id);
	} catch (error) {
		formError(pluginsDialog, (error as Error).message);
	}
});

$('copy').addEventListener('click', async () => {
	await navigator.clipboard.writeText($('plugin-problem').querySelector('code')!.textContent!);
	$('copy').textContent = 'Copied';
	setTimeout(() => ($('copy').textContent = 'Copy'), 2000);
});

$('remove-plugin').addEventListener('click', async () => {
	const button = $('remove-plugin');
	if (button.textContent === 'Remove') {
		button.textContent = 'Really remove?';
		return;
	}
	try {
		await vpn.removePlugin(shown!.id);
		pluginDialog.close();
	} catch (error) {
		formError(pluginForm, (error as Error).message);
	}
});

// ---- Start ----

const update = (next: Snapshot) => {
	const joined = JSON.stringify(next.auto.networks) !== JSON.stringify(snapshot.auto.networks);
	snapshot = next;
	render();
	if (joined && $<HTMLDialogElement>('settings-dialog').open) showNetworks();
};
vpn.onSnapshot(update);
void vpn.snapshot().then(update);
