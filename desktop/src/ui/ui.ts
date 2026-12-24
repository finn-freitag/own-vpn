import type { Api, Connection, PickedFile, Snapshot } from '../types.ts';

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

let snapshot: Snapshot = { connections: [] };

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

function render(): void {
	const { connections, problem } = snapshot;
	const active = connections.filter((c) => c.state !== 'off');
	const current = active.find((c) => c.state === 'on') ?? active[0];

	let headline = 'Not connected';
	let detail = connections.length ? 'Choose a VPN to connect.' : '';
	if (problem) {
		headline = 'Not available';
		detail = problem;
	} else if (current?.state === 'on') {
		headline = active.length > 1 ? `Connected to ${active.length} VPNs` : current.name;
		detail = 'Connected';
		if (current.silent) detail = 'The server does not answer. Check that it is running and reachable.';
		else if (current.traffic) detail += ` · ↓ ${bytes(current.traffic.received)} · ↑ ${bytes(current.traffic.sent)}`;
	} else if (current) {
		headline = current.name;
		detail = STATE_TEXT[current.state];
	}
	setText($('headline'), headline);
	setText($('detail'), detail);
	$('status').className = current?.state === 'on' ? (current.silent ? 'silent' : 'on') : '';
	$('disconnect').hidden = !current;
	$('disconnect').textContent = current?.state === 'connecting' ? 'Cancel' : 'Disconnect';
	$('empty').hidden = connections.length > 0 || !!problem;
	$<HTMLButtonElement>('add').disabled = !!problem;
	renderList(connections);
}

function setText(element: Element, text: string): void {
	if (element.textContent !== text) element.textContent = text;
}

/** Reuses the existing elements, so that focus and clicks survive an update. */
function renderList(connections: Connection[]): void {
	const list = $('list');
	const old = new Map([...list.children].map((li) => [(li as HTMLElement).dataset.uuid, li as HTMLElement]));
	connections.forEach((c, index) => {
		let li = old.get(c.uuid);
		old.delete(c.uuid);
		if (!li) {
			li = ($<HTMLTemplateElement>('item').content.cloneNode(true) as DocumentFragment).querySelector('li')!;
			li.dataset.uuid = c.uuid;
			li.querySelector('.connection')!.addEventListener('click', () => void toggle(c.uuid));
			li.querySelector('.edit')!.addEventListener('click', () => openEdit(c.uuid));
		}
		if (list.children[index] !== li) list.insertBefore(li, list.children[index] ?? null);
		li.className = c.state;
		setText(li.querySelector('.label')!, c.label);
		setText(li.querySelector('.name')!, c.name);
		setText(li.querySelector('.sub')!, [KINDS[c.kind] ?? c.kind, c.server].filter(Boolean).join(' · '));
		setText(li.querySelector('.state')!, STATE_TEXT[c.state]);
		li.querySelector('.connection')!.setAttribute('aria-pressed', String(c.state === 'on'));
		li.querySelector('.edit')!.setAttribute('aria-label', `Edit ${c.name}`);
	});
	for (const li of old.values()) li.remove();
}

const find = (uuid: string) => snapshot.connections.find((c) => c.uuid === uuid);

function notice(id: 'error' | 'info', text: string): void {
	$(id).textContent = text;
	$(id).hidden = !text;
}

async function toggle(uuid: string): Promise<void> {
	const off = find(uuid)?.state === 'off';
	await attempt(() => (off ? vpn.connect(uuid) : vpn.disconnect()));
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

function formError(form: HTMLFormElement, text: string): void {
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

function openEdit(uuid: string): void {
	const connection = find(uuid);
	if (!connection) return;
	edited = uuid;
	const form = $<HTMLFormElement>('form-edit');
	formError(form, '');
	field(form, 'name').value = connection.name;
	field(form, 'label').value = connection.label;
	field(form, 'split').checked = !!connection.split;
	field(form, 'server').value = connection.server;
	field(form, 'protocol').value = connection.protocol ?? '';
	$('login-fields').hidden = connection.kind !== 'openconnect';
	$('split-field').hidden = connection.split === null;
	$('reconnect-hint').hidden = connection.state === 'off' || connection.split === null;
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

// ---- Start ----

const update = (next: Snapshot) => {
	snapshot = next;
	render();
};
vpn.onSnapshot(update);
void vpn.snapshot().then(update);
