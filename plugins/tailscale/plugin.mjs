/**
 * Own VPN plugin for Tailscale. It controls the tailscale program of the system:
 * the tailnet is a network, and every exit node is a tunnel.
 *
 * Never use "tailscale login" here: it starts a new profile that forgets which user may
 * control Tailscale, so that every later command would need root.
 */
import { execFile, spawn } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';

const CANCELLED = 'The connection was cancelled.';
const DEFAULT_SERVER = 'https://controlplane.tailscale.com';
const POLL = Number(process.env.OWN_VPN_TEST_POLL) || 5000;
/** Tailscale answers queries for the names of the devices here, even if the system does not use it. */
const DNS_SERVER = '100.100.100.100';
const user = userInfo();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const send = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);

// ---- The tailscale program ----

/** Its error messages explain the solution for the command line, only keep the reason. */
const reason = (output) => output.replace(/https?:\/\/\S+/g, '').split('\n').map((l) => l.trim()).filter(Boolean)[0] ?? 'Tailscale reported an error.';

function tailscale(...args) {
	return new Promise((resolve, reject) => {
		execFile('tailscale', args, { timeout: 15_000, maxBuffer: 50_000_000 }, (error, stdout, stderr) => {
			if (!error) resolve(stdout);
			else reject(Object.assign(new Error(reason(stderr || error.message)), { code: error.code }));
		});
	});
}

async function read() {
	const [status, prefs] = await Promise.all([tailscale('status', '--json'), tailscale('debug', 'prefs')]);
	return { status: JSON.parse(status), prefs: JSON.parse(prefs) };
}

const isRunning = ({ BackendState }) => BackendState === 'Running';
const isLoggedOut = ({ status, prefs }) => status.BackendState === 'NeedsLogin' || !!prefs.LoggedOut;
/** Exit nodes of the tailnet. The hundreds of the Mullvad add-on have a location and are left out. */
const exitNodes = (status) => Object.values(status.Peer ?? {}).filter((p) => p.ExitNodeOption && !p.Location);

/** What the user has to do before the plugin can work */
function problemOf(error, prefs) {
	if (error?.code === 'ENOENT') {
		return { problem: 'Tailscale is not installed. Install it as described on https://tailscale.com/download/linux' };
	}
	if (error && /connect to local tailscaled/.test(error.message)) {
		return { problem: 'The Tailscale service is not running. Start it with this command:', command: 'sudo systemctl enable --now tailscaled' };
	}
	if (error) return { problem: error.message };
	if (user.uid !== 0 && prefs.OperatorUser !== user.username) {
		return {
			problem: 'Tailscale only accepts commands from the administrator. Allow your user to control it with this command:',
			command: `sudo tailscale set --operator=${user.username}`,
		};
	}
	return null;
}

// ---- Own data ----

const file = path.join(process.env.OWN_VPN_DATA ?? '.', 'data.json');
/** server: own login server. exitNodes: the last known ones, Tailscale forgets them while disconnected. */
let data = { server: undefined, exitNodes: [] };
try {
	data = { ...data, ...JSON.parse(await readFile(file, 'utf8')) };
} catch {}

async function store(changes) {
	const next = { ...data, ...changes };
	if (JSON.stringify(next) === JSON.stringify(data)) return;
	data = next;
	await writeFile(file, JSON.stringify(data));
}

// ---- Connections ----

/** Connections that are changing at the moment */
const changing = new Map();

async function list() {
	let state;
	try {
		state = await read();
	} catch (error) {
		return { ...problemOf(error), connections: [] };
	}
	const { status, prefs } = state;
	const problem = problemOf(null, prefs);
	if (problem) return { ...problem, connections: [] };

	const running = isRunning(status);
	const { Name = '', MagicDNSSuffix, MagicDNSEnabled } = status.CurrentTailnet ?? {};
	if (running) await store({ exitNodes: exitNodes(status).map((p) => ({ id: p.ID, name: p.HostName })) });
	else if (isLoggedOut(state)) await store({ exitNodes: [] });
	return {
		connections: [
			{
				id: 'tailnet',
				role: 'network',
				name: 'Tailnet',
				server: Name,
				state: changing.get('tailnet') ?? (running ? 'on' : status.BackendState === 'Starting' ? 'connecting' : 'off'),
				...(MagicDNSEnabled && MagicDNSSuffix && { dns: { domains: [MagicDNSSuffix], servers: [DNS_SERVER] } }),
			},
			...data.exitNodes.map(({ id, name }) => ({
				id: `exit:${id}`,
				role: 'tunnel',
				name,
				kind: 'Tailscale exit node',
				state: changing.get(`exit:${id}`) ?? (running && prefs.ExitNodeID === id ? 'on' : 'off'),
			})),
		],
	};
}

let starting;
let program;

/** Connects to the tailnet, the user may have to log in for that. */
function up() {
	return (starting ??= bringUp().finally(() => (starting = program = undefined)));
}

async function bringUp() {
	const state = await read();
	if (isRunning(state.status)) return;
	const { prefs } = state;
	// It would become active again, even if another tunnel is connected by now.
	if (prefs.ExitNodeID) await tailscale('set', '--exit-node=');

	const args = ['up'];
	const server = data.server ?? prefs.ControlURL;
	if (isLoggedOut(state) && (server || DEFAULT_SERVER) !== (prefs.ControlURL || DEFAULT_SERVER)) {
		// With any option, all other changed settings have to be repeated.
		args.push(`--login-server=${server || DEFAULT_SERVER}`);
		if (prefs.OperatorUser) args.push(`--operator=${prefs.OperatorUser}`);
		if (prefs.RouteAll) args.push('--accept-routes');
		if (!prefs.CorpDNS) args.push('--accept-dns=false');
		if (prefs.ExitNodeAllowLANAccess) args.push('--exit-node-allow-lan-access');
	}
	await new Promise((resolve, reject) => {
		let output = '';
		let opened = false;
		program = spawn('tailscale', args, { stdio: ['ignore', 'pipe', 'pipe'] });
		const onData = (chunk) => {
			output += chunk;
			const url = /To authenticate, visit:\s+(https?:\/\/\S+)\s/.exec(output)?.[1];
			if (url && !opened) {
				opened = true;
				send({ event: 'open', url });
			}
		};
		program.stdout.setEncoding('utf8').on('data', onData);
		program.stderr.setEncoding('utf8').on('data', onData);
		program.on('error', reject);
		program.on('close', (code, signal) => {
			if (signal) reject(new Error(CANCELLED));
			else if (code) reject(new Error(reason(output)));
			else resolve();
		});
	});
}

async function connectExitNode(id, job) {
	// Right after connecting to the tailnet, the other devices are not known yet.
	const end = Date.now() + (isRunning((await read()).status) ? 0 : 10_000);
	await up();
	let node;
	for (;;) {
		node = exitNodes((await read()).status).find((p) => p.ID === id);
		if (job.cancelled) throw new Error(CANCELLED);
		if (node?.Online || Date.now() > end) break;
		await sleep(500);
	}
	const name = node?.HostName ?? data.exitNodes.find((n) => n.id === id)?.name ?? 'This device';
	if (!node) throw new Error(`${name} is no longer an exit node.`);
	if (!node.Online) throw new Error(`${name} is offline.`);
	await tailscale('set', `--exit-node=${node.TailscaleIPs[0]}`);
}

/** Running connects, a disconnect cancels them and waits for their end. */
const jobs = new Map();

/** What the app was told last */
let shown;

const methods = {
	async list() {
		const answer = await list();
		shown = JSON.stringify(answer);
		return answer;
	},

	async connect({ id }) {
		const job = { cancelled: false };
		job.done = during(id, 'connecting', () => (id === 'tailnet' ? up() : connectExitNode(id.replace('exit:', ''), job)));
		jobs.set(id, job);
		try {
			await job.done;
		} finally {
			if (jobs.get(id) === job) jobs.delete(id);
		}
	},

	disconnect: ({ id }) =>
		during(id, 'disconnecting', async () => {
			const job = jobs.get(id);
			if (job) {
				job.cancelled = true;
				program?.kill();
				await job.done.catch(() => {});
			}
			const { status, prefs } = await read();
			if (prefs.ExitNodeID && (id === 'tailnet' || id === `exit:${prefs.ExitNodeID}`)) await tailscale('set', '--exit-node=');
			if (id === 'tailnet' && (prefs.WantRunning || isRunning(status))) await tailscale('down');
		}),

	async settings() {
		const { prefs } = await read();
		const server = data.server ?? prefs.ControlURL;
		return [
			{
				name: 'routes',
				type: 'checkbox',
				label: 'Reach networks behind other devices',
				hint: 'Uses the subnet routes that devices in your tailnet offer.',
				value: !!prefs.RouteAll,
			},
			{
				name: 'lan',
				type: 'checkbox',
				label: 'Keep the local network reachable',
				hint: 'For example your printer, while you use an exit node.',
				value: !!prefs.ExitNodeAllowLANAccess,
			},
			{
				name: 'dns',
				type: 'checkbox',
				label: 'Use the DNS settings of the tailnet',
				hint: 'Turn this off if they bypass a DNS filter. The filter also finds the names of your devices.',
				value: !!prefs.CorpDNS,
			},
			{
				name: 'server',
				type: 'text',
				label: 'Login server',
				hint: 'Only needed for your own server, such as Headscale. Used at the next login.',
				placeholder: DEFAULT_SERVER,
				value: server && server !== DEFAULT_SERVER ? server : '',
			},
		];
	},

	async save({ values }) {
		const server = String(values.server ?? '').trim().replace(/\/+$/, '');
		if (server && !/^https?:\/\/[^\s/?#]+$/.test(server)) throw new Error('Enter the login server like https://headscale.example.com.');
		const state = await read();
		if (!isLoggedOut(state) && (server || DEFAULT_SERVER) !== (state.prefs.ControlURL || DEFAULT_SERVER)) {
			throw new Error('You are logged in to another server. Run "tailscale logout" first to change it.');
		}
		await tailscale('set', `--accept-routes=${!!values.routes}`, `--exit-node-allow-lan-access=${!!values.lan}`, `--accept-dns=${!!values.dns}`);
		await store({ server });
	},
};

/** Shows a state while an action is running. A newer action takes over the display. */
async function during(id, state, action) {
	changing.set(id, state);
	send({ event: 'change' });
	try {
		await action();
	} finally {
		if (changing.get(id) === state) changing.delete(id);
		send({ event: 'change' });
	}
}

// ---- Messages of the app ----

createInterface({ input: process.stdin })
	.on('line', async (line) => {
		const { id, method, params } = JSON.parse(line);
		try {
			if (!Object.hasOwn(methods, method)) throw new Error(`Unknown method ${method}.`);
			send({ id, result: (await methods[method](params)) ?? null });
		} catch (error) {
			send({ id, error: error.message });
		}
	})
	.on('close', () => {
		program?.kill();
		process.exit();
	});

// Notice changes made outside of the app.
for (;;) {
	await sleep(POLL);
	if (shown && JSON.stringify(await list()) !== shown) send({ event: 'change' });
}
