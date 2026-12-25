/**
 * Own VPN plugin for Tor. The helper (see src/) runs the included Tor program, and sends everything
 * that arrives at a tun device of NetworkManager through it.
 *
 * The helper is a service of the user, so it keeps running without the app. If it crashes, the device
 * stays: then nothing works until it is back, but nothing bypasses Tor either.
 */
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { createInterface } from 'node:readline';

const NAME = 'own-vpn-tor'; // device, profile, service and runtime folder
const ADDRESS = '198.18.54.1';
const HELPER_ADDRESS = '198.18.54.2';
const ADDRESS6 = 'fd4f:7650:4f00::1';
const HELPER_ADDRESS6 = 'fd4f:7650:4f00::2';
/**
 * The router of a network can announce routes to any address, and they would win against a normal default route. So
 * everything goes to a routing table of its own first, except for addresses that do not exist on the internet.
 */
const TABLE = 39270;
const LOCAL = ['10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'];
const LOCAL6 = ['fc00::/7', 'fe80::/10'];
/** Addresses of the helper and of .onion sites, they would count as local */
const OWN6 = 'fd4f:7650:4e00::/39';
const rules = (all, local, own = []) => [
	...own.map((to) => `priority 29995 from ${all} to ${to} table ${TABLE}`),
	...local.map((to) => `priority 30000 from ${all} to ${to} table 254 suppress_prefixlength 0`),
	`priority 30001 from ${all} table ${TABLE}`,
].join(', ');
const CANCELLED = 'The connection was cancelled.';
const BYPASSED = 'Another program manages the DNS of your system, so others could see which sites you visit. Close other VPN programs and try again.';
const UNROUTED = 'Another connection has priority over Tor, so your traffic would bypass it. Close other VPN programs and try again.';
const FIREWALL_FILTER = 'Your firewall drops the answers to Tor, because its reverse path filter is strict. Set it to loose. On NixOS, that is networking.firewall.checkReversePath = "loose".';
const KERNEL_FILTER = 'Your system drops the answers to Tor, because its reverse path filter is strict. Change that with "sudo sysctl -w net.ipv4.conf.all.rp_filter=2".';
const POLL = Number(process.env.OWN_VPN_TEST_POLL) || 5000;
/** Give up if connecting does not make any progress for this time. */
const PATIENCE = Number(process.env.OWN_VPN_TEST_PATIENCE) || 90_000;

const folder = process.env.OWN_VPN_DATA ?? '.';
const optionsFile = path.join(folder, 'torrc');
const program = path.join(import.meta.dirname, `tor-${process.arch}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const send = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);

function run(command, args, timeout = 30_000) {
	return new Promise((resolve, reject) => {
		execFile(command, args, { timeout }, (error, stdout, stderr) => {
			if (!error) resolve(stdout);
			else reject(Object.assign(new Error(stderr.trim() || error.message), { stdout, code: error.code }));
		});
	});
}
const quiet = (...args) => run(...args).catch(() => '');

// ---- Service ----

const hasDevice = () => existsSync(`/sys/class/net/${NAME}`);

async function serviceState() {
	const answer = await run('systemctl', ['--user', 'is-active', `${NAME}.service`]).catch((error) => {
		if (!error.stdout) throw error;
		return error.stdout;
	});
	return { active: 'on', reloading: 'on', activating: 'connecting', deactivating: 'disconnecting' }[answer.trim()] ?? 'off';
}

const readStatus = async () => ({
	progress: 0,
	...(await readFile(path.join(process.env.XDG_RUNTIME_DIR ?? '/nowhere', NAME, 'status.json'), 'utf8').then(JSON.parse).catch(() => ({}))),
});

/** Whether the system asks the helper, tested with a name that only the helper knows. */
const usesOurDns = async (timeout) => (await quiet('getent', ['ahostsv4', `${randomUUID()}.tor.own-vpn.internal`], timeout)).includes(HELPER_ADDRESS);

/** The kernel has its own reverse path filter: 1 is strict and 2 is loose. The higher value of the device and of "all" counts. */
async function isKernelStrict() {
	const base = '/proc/sys/net/ipv4/conf';
	const values = {};
	for (const device of await readdir(base).catch(() => [])) values[device] = (await readFile(`${base}/${device}/rp_filter`, 'utf8').catch(() => '0')).trim();
	const { all, default: _, lo, ...devices } = values;
	return Object.values(devices).some((value) => Math.max(value, all) === 1);
}

async function start(job) {
	const step = async (promise) => {
		const result = await promise;
		if (job.cancelled) throw new Error(CANCELLED);
		return result;
	};
	await step(stop());
	await quiet('systemctl', ['--user', 'reset-failed', `${NAME}.service`]);
	await step(run('systemd-run', [
		'--user', '--quiet', '--collect', `--unit=${NAME}`, '--description=Tor for Own VPN',
		'--property=Restart=on-failure', '--property=RestartSec=1', '--property=StartLimitIntervalSec=0',
		`--property=RuntimeDirectory=${NAME}`, '--property=RuntimeDirectoryMode=0700',
		path.join(import.meta.dirname, `helper-${process.arch}`), NAME, HELPER_ADDRESS, folder, program,
	]));

	// Only change the routes when Tor is ready.
	let progress = -1;
	let end = Date.now() + PATIENCE;
	for (;;) {
		const status = await step(readStatus());
		if (status.progress === 100) break;
		if (status.progress > progress) {
			progress = status.progress;
			end = Date.now() + PATIENCE;
			send({ event: 'change' });
		}
		const restarts = Number(await quiet('systemctl', ['--user', 'show', '--property=NRestarts', '--value', `${NAME}.service`]));
		if (restarts > 2) {
			const log = (await quiet('journalctl', ['--user', `--unit=${NAME}`, '--lines=30', '--output=cat'])).split('\n');
			const reason = log.findLast((l) => /\[(warn|err)\]/.test(l))?.replace(/^.*\[\w+\] /, '');
			throw new Error(`Tor does not start. ${reason ?? ''}`.trim());
		}
		if (Date.now() > end) throw new Error(`Could not connect to the Tor network. ${status.problem ?? ''}`.trim());
		await step(sleep(200));
	}

	const hasIpv6 = existsSync('/proc/net/if_inet6');
	await step(run('nmcli', [
		'connection', 'add', 'save', 'no', 'type', 'tun', 'ifname', NAME, 'con-name', NAME, 'autoconnect', 'no', 'tun.owner', String(process.getuid()),
		'connection.permissions', `user:${process.env.USER || (await run('id', ['-un'])).trim()}`,
		'ipv4.method', 'manual', 'ipv4.addresses', `${ADDRESS}/30`, 'ipv4.gateway', HELPER_ADDRESS, 'ipv4.route-metric', '1',
		'ipv4.routes', `0.0.0.0/1 table=${TABLE}, 128.0.0.0/1 table=${TABLE}`, 'ipv4.routing-rules', rules('0.0.0.0/0', LOCAL),
		'ipv4.dns', HELPER_ADDRESS, 'ipv4.dns-priority', '-50', 'ipv4.dns-search', '~',
		...(hasIpv6 ? [
			'ipv6.method', 'manual', 'ipv6.addresses', `${ADDRESS6}/126`, 'ipv6.gateway', HELPER_ADDRESS6, 'ipv6.route-metric', '1',
			'ipv6.routes', `::/1 table=${TABLE}, 8000::/1 table=${TABLE}`, 'ipv6.routing-rules', rules('::/0', LOCAL6, [OWN6]),
		] : ['ipv6.method', 'disabled']),
	]));
	await step(run('nmcli', ['--wait', '20', 'connection', 'up', NAME]));

	for (end = Date.now() + 25_000; ; await step(sleep(100))) {
		const status = await step(readStatus());
		if (status.ready) break;
		if (status.filtered) throw new Error((await isKernelStrict()) ? KERNEL_FILTER : FIREWALL_FILTER);
		if (Date.now() > end) throw new Error(status.routed ? 'Tor does not answer any more.' : UNROUTED);
	}
	// The first queries can get lost while everything starts, so rather ask again than wait for them.
	for (end = Date.now() + 8000; !(await step(usesOurDns(Date.now() < end - 4000 ? 500 : 3000))); await step(sleep(100))) {
		if (Date.now() > end) throw new Error(BYPASSED);
	}
}

async function stop() {
	// The device goes first, because everything hangs while it has no helper. It takes a moment to disappear.
	await quiet('nmcli', ['--wait', '5', 'connection', 'delete', NAME]);
	for (const end = Date.now() + 3000; hasDevice() && Date.now() < end; ) await sleep(30);
	await quiet('systemctl', ['--user', 'stop', `${NAME}.service`]);
}

const ROW = { id: 'tor', role: 'tunnel', exclusive: true, name: 'Tor', kind: 'Tor network' };
let job;
let stopping = false;

async function list() {
	let state;
	try {
		state = await serviceState();
	} catch {
		return { problem: 'This plugin needs systemd, which is not available for your user.' };
	}
	const status = state === 'off' ? {} : await readStatus();
	if (stopping) state = 'disconnecting';
	else if (job) state = 'connecting';
	else if (state === 'on' && !status.ready) state = 'connecting'; // after a crash
	let server = '';
	if (state === 'off' && !stopping && !job && hasDevice()) {
		// Somebody has stopped the service, but not the device.
		return { connections: [{ ...ROW, state: 'on', server: 'stopped, disconnect to use the internet again' }] };
	}
	if (state === 'on') server = 'hides only your address';
	if (state === 'connecting' && status.progress < 100) server = status.problem || `${status.progress} %`;
	return { connections: [{ ...ROW, state, server }] };
}

// ---- Settings ----

async function checkOptions(text) {
	const file = `${optionsFile}.${randomUUID()}`;
	await mkdir(path.join(folder, 'tor'), { recursive: true, mode: 0o700 });
	await writeFile(file, text, { mode: 0o600 });
	try {
		await run(program, ['--defaults-torrc', '/dev/null', '-f', file, '--verify-config', '--DataDirectory', path.join(folder, 'tor'), '--SocksPort', '0']);
		await rename(file, optionsFile);
	} catch (error) {
		const reasons = String(error.stdout ?? '').split('\n').filter((l) => /\[(warn|err)\]/.test(l)).map((l) => l.replace(/^.*\[\w+\] /, ''));
		const reason = reasons.find((l) => !/geoip|^Reading config failed/i.test(l)) ?? error.message;
		throw new Error(`Tor does not accept these options. ${reason.replace(/^Failed to parse\/validate config: /, '')}`);
	} finally {
		await rm(file, { force: true });
	}
}

// ---- Messages of the app ----

/** What the app was told last */
let shown;

const methods = {
	async list() {
		const answer = await list();
		shown = JSON.stringify(answer);
		return answer;
	},

	async connect() {
		if (job) return job.done;
		const own = (job = { cancelled: false });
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

	settings: async () => [
		{
			name: 'options',
			type: 'textarea',
			label: 'Additional Tor options',
			hint: 'For experts, as in the file torrc. For example bridges, if your network blocks Tor. Used the next time you connect.',
			placeholder: 'UseBridges 1\nBridge 192.0.2.1:443 FINGERPRINT',
			value: await readFile(optionsFile, 'utf8').catch(() => ''),
		},
	],

	async save({ values }) {
		await checkOptions(`${String(values.options ?? '').trim()}\n`);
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

// Notice changes made outside of the app, and crashes.
for (;;) {
	await sleep(POLL);
	if (shown && !job && !stopping && JSON.stringify(await list()) !== shown) send({ event: 'change' });
}
