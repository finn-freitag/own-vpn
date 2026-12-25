/**
 * Own VPN plugin for DNS rules. The helper (see src/) answers all DNS queries of this computer.
 * It sits behind a tun device of NetworkManager whose DNS server has priority over all others.
 *
 * The helper is a service of the user and also controls the device. So it keeps running without the
 * app, and the normal DNS comes back whenever the helper ends.
 */
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import path from 'node:path';
import { createInterface } from 'node:readline';

const NAME = 'own-vpn-dns'; // device, profile and service
const DEVICE_ADDRESS = '198.18.53.1';
const HELPER_ADDRESS = '198.18.53.2';
/** Its own routing table for the address of the helper. Otherwise a VPN would take the queries, or a route of the network. */
const TABLE = 39253;
/** The app gives VPNs -50, the lowest one wins. */
const PRIORITY = '-100';
const CANCELLED = 'The connection was cancelled.';
const BYPASSED = 'Another program manages the DNS of your system, so the rules have no effect. If it is Tailscale, turn off the DNS settings of the tailnet.';
const EXAMPLE_LIST = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts';
const POLL = Number(process.env.OWN_VPN_TEST_POLL) || 5000;

const folder = process.env.OWN_VPN_DATA ?? '.';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const send = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);

function run(program, args, timeout = 30_000) {
	return new Promise((resolve, reject) => {
		execFile(program, args, { timeout }, (error, stdout, stderr) => {
			if (!error) resolve(stdout);
			else reject(Object.assign(new Error(stderr.trim() || error.message), { stdout, code: error.code }));
		});
	});
}
const quiet = (...args) => run(...args).catch(() => '');
const readJson = async (name) => JSON.parse(await readFile(path.join(folder, name), 'utf8'));

// ---- Rules ----

let config = { block: [], allow: [], redirects: [], lists: [], strict: false, routes: [] };
try {
	config = { ...config, ...(await readJson('config.json')) };
} catch {}

async function store(changes) {
	const next = { ...config, ...changes };
	if (JSON.stringify(next) === JSON.stringify(config)) return;
	config = next;
	const file = path.join(folder, 'config.json');
	const temporary = `${file}.${randomUUID()}`;
	await writeFile(temporary, JSON.stringify(config), { mode: 0o600 });
	await rename(temporary, file);
	await quiet('systemctl', ['--user', 'kill', '--signal=HUP', `${NAME}.service`]); // only works while it is running
	await quiet('resolvectl', ['flush-caches']);
}

const lines = (text) => String(text ?? '').split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean);
const unique = (list) => [...new Set(list)];

/** Accepts what people paste, such as "https://www.example.com/page" or "*.example.com". */
function domain(text) {
	const host = text.replace(/^[a-z]+:\/\//i, '').replace(/^\*?\./, '').replace(/[/?].*/, '').replace(/\.$/, '');
	try {
		const { hostname } = new URL(`http://${host}`);
		const labels = hostname.split('.');
		if (!isIP(hostname) && hostname.length <= 253 && labels.every((l) => /^[a-z0-9_-]{1,63}$/.test(l))) return hostname;
	} catch {}
	throw new Error(`"${text}" is not a domain.`);
}

function redirect(line) {
	const [from, to, ...rest] = line.split(/[\s=→]+/);
	if (!to || rest.length) throw new Error(`Write a domain and its target, like "nas.home 192.168.1.5", instead of "${line}".`);
	const result = { domain: domain(from), target: isIP(to) ? to : domain(to) };
	if (result.domain === result.target) throw new Error(`"${from}" leads to itself.`);
	return result;
}

function listAddress(text) {
	if (!/^https?:\/\/[^\s/]+/.test(text) || !URL.canParse(text)) throw new Error(`"${text}" is not the address of a blocklist.`);
	return text;
}

// ---- Service ----

async function serviceState() {
	const answer = await run('systemctl', ['--user', 'is-active', `${NAME}.service`]).catch((error) => {
		if (!error.stdout) throw error;
		return error.stdout;
	});
	return { active: 'on', reloading: 'on', activating: 'connecting', deactivating: 'disconnecting' }[answer.trim()] ?? 'off';
}

/** Whether the system asks the helper, tested with a name that only the helper knows. */
const isUsed = async (timeout) => (await quiet('getent', ['ahostsv4', `${randomUUID()}.probe.own-vpn.internal`], timeout)).includes(HELPER_ADDRESS);

const absolute = async (program) => (await run('sh', ['-c', `command -v ${program}`])).trim();
/** Quotes for the settings of systemd, where % and $ are special. */
const quote = (text) => `"${text.replace(/[\\"]/g, '\\$&').replace(/[%$]/g, '$&$&')}"`;

async function start(job) {
	const step = async (promise) => {
		const result = await promise;
		if (job.cancelled) throw new Error(CANCELLED);
		return result;
	};
	// It does not exist before the first change.
	await writeFile(path.join(folder, 'config.json'), JSON.stringify(config), { mode: 0o600 });
	await step(removeProfile());
	await step(run('nmcli', [
		'connection', 'add', 'save', 'no', 'type', 'tun', 'ifname', NAME, 'con-name', NAME, 'autoconnect', 'no', 'tun.owner', String(process.getuid()),
		'connection.permissions', `user:${process.env.USER || (await run('id', ['-un'])).trim()}`,
		'ipv4.method', 'manual', 'ipv4.addresses', `${DEVICE_ADDRESS}/30`, 'ipv4.never-default', 'yes',
		'ipv4.routes', `${HELPER_ADDRESS}/32 table=${TABLE}`, 'ipv4.routing-rules', `priority 29980 from 0.0.0.0/0 to ${HELPER_ADDRESS}/32 table ${TABLE}`,
		'ipv4.dns', HELPER_ADDRESS, 'ipv4.dns-priority', PRIORITY, 'ipv4.dns-search', '~', 'ipv6.method', 'disabled',
	]));
	const nmcli = quote(await absolute('nmcli'));
	await quiet('systemctl', ['--user', 'reset-failed', `${NAME}.service`]);
	try {
		await step(run('systemd-run', [
			'--user', '--quiet', '--collect', `--unit=${NAME}`, '--description=DNS rules of Own VPN',
			'--property=Restart=on-failure', '--property=RestartSec=1',
			`--property=ExecStartPre=${nmcli} --wait 15 connection up ${NAME}`,
			`--property=ExecStopPost=-${nmcli} --wait 5 connection down ${NAME}`,
			path.join(import.meta.dirname, `helper-${process.arch}`), NAME, HELPER_ADDRESS, folder,
		]));
	} catch (error) {
		if (job.cancelled) throw error;
		const log = await quiet('journalctl', ['--user', `--unit=${NAME}`, '--lines=20', '--output=cat']);
		throw new Error(`The DNS rules could not be started. ${/^Error: .*/m.exec(log)?.[0] ?? error.message}`);
	}
	// The first queries can get lost while everything starts, so rather ask again than wait for them.
	for (const end = Date.now() + 8000; !(await step(isUsed(Date.now() < end - 4000 ? 500 : 3000))); await sleep(100)) {
		if (Date.now() < end) continue;
		if ((await serviceState()) === 'on') throw new Error(BYPASSED);
		const log = (await quiet('journalctl', ['--user', `--unit=${NAME}`, '--lines=20', '--output=cat'])).trim().split('\n');
		throw new Error(`The DNS rules stopped unexpectedly. ${log.findLast((l) => l && !/^(Connection|own-vpn-dns)/.test(l)) ?? ''}`.trim());
	}
}

const removeProfile = () => quiet('nmcli', ['--wait', '5', 'connection', 'delete', NAME]);

async function stop() {
	await quiet('systemctl', ['--user', 'stop', `${NAME}.service`]);
	await removeProfile();
}

let job;
let stopping = false;
let bypassed = 0;

const count = (n, what) => `${n.toLocaleString('en')} ${what}${n === 1 ? '' : 's'}`;

async function list() {
	let state;
	try {
		state = await serviceState();
	} catch {
		return { problem: 'This plugin needs systemd, which is not available for your user.' };
	}
	if (stopping) state = 'disconnecting';
	else if (job) state = 'connecting';
	const { domains = 0, failed } = state === 'on' ? await readJson('status.json').catch(() => ({})) : {};
	const blocked = config.block.length + domains;
	const broken = Object.keys(failed ?? {}).filter((url) => config.lists.includes(url)).length;
	return {
		connections: [{
			id: 'rules',
			role: 'filter',
			name: 'DNS rules',
			state,
			kind: config.strict ? 'Only allowed domains' : blocked ? `${count(blocked, 'domain')} blocked` : 'Filter',
			server: state === 'on' && bypassed > 1 ? 'no effect, another program manages DNS' : broken ? `${count(broken, 'blocklist')} could not be loaded` : '',
		}],
	};
}

// ---- Messages of the app ----

/** What the app was told last */
let shown;

const methods = {
	async list({ dns }) {
		if (dns) await store({ routes: dns });
		const answer = await list();
		shown = JSON.stringify(answer);
		return answer;
	},

	async connect() {
		if (job) return job.done;
		const own = (job = { cancelled: false });
		bypassed = 0;
		own.done = start(own).catch(async (error) => {
			await stop();
			throw own.cancelled ? new Error(CANCELLED) : error;
		});
		send({ event: 'change' });
		try {
			await own.done;
		} finally {
			job = undefined;
			send({ event: 'change' });
		}
	},

	async disconnect() {
		stopping = true;
		send({ event: 'change' });
		try {
			if (job) {
				job.cancelled = true;
				await job.done.catch(() => {});
			}
			await stop();
		} finally {
			stopping = false;
			send({ event: 'change' });
		}
	},

	settings: () => [
		{
			name: 'mode',
			type: 'select',
			label: 'Mode',
			value: config.strict ? 'strict' : 'block',
			options: [
				{ value: 'block', label: 'Block some domains' },
				{ value: 'strict', label: 'Block everything except allowed domains' },
			],
		},
		{
			name: 'block',
			type: 'textarea',
			label: 'Blocked domains',
			hint: 'One per line. Rules always include all subdomains.',
			placeholder: 'ads.example.com',
			value: config.block.join('\n'),
		},
		{ name: 'allow', type: 'textarea', label: 'Allowed domains', hint: 'They win over blocked ones.', placeholder: 'good.example.com', value: config.allow.join('\n') },
		{
			name: 'redirects',
			type: 'textarea',
			label: 'Other targets',
			hint: 'A domain, and the address or domain it should lead to.',
			placeholder: 'nas.home 192.168.1.5',
			value: config.redirects.map((r) => `${r.domain} ${r.target}`).join('\n'),
		},
		{ name: 'lists', type: 'textarea', label: 'Blocklists', hint: 'Addresses of lists, updated every day.', placeholder: EXAMPLE_LIST, value: config.lists.join('\n') },
	],

	async save({ values }) {
		await store({
			strict: values.mode === 'strict',
			block: unique(lines(values.block).map(domain)),
			allow: unique(lines(values.allow).map(domain)),
			redirects: lines(values.redirects).map(redirect),
			lists: unique(String(values.lists ?? '').split(/\s+/).filter(Boolean).map(listAddress)),
		});
		send({ event: 'change' });
	},
};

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
	.on('close', async () => {
		if (job) {
			job.cancelled = true;
			await job.done.catch(() => {});
		}
		process.exit();
	});

// Notice changes made outside of the app.
for (;;) {
	await sleep(POLL);
	if (!shown || job || stopping) continue;
	// Changing the network interrupts DNS for a moment, so one failure means nothing.
	if ((await serviceState().catch(() => 'off')) === 'on') bypassed = (await isUsed(3000)) ? 0 : bypassed + 1;
	if (JSON.stringify(await list()) !== shown) send({ event: 'change' });
}
