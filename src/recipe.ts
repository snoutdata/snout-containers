/**
 * How a container is run: the names, the network, the limits and the `podman` arguments.
 *
 * Pure. Everything here is a value in and arguments out, so the runner's tests can check the exact
 * command a host will run without a host.
 *
 * ## The engine this assumes
 *
 * The runner talks to a podman service of its own (`CONTAINER_HOST`) whose `containers.conf` makes
 * every container it creates run under the runtime `runsc-snoutct` (gVisor with `--ignore-cgroups
 * --network=host`) in a user namespace of its own (`userns = "auto"`). That is why no runtime and no
 * user namespace appear in the arguments below: podman's remote API accepts neither per container,
 * so they are the service's defaults, and the runner checks the service's runtime before it runs
 * anything (`runner.ts`). README.md, "The engine", is how a host gets it.
 *
 * ## Limits come from a systemd slice, made before the container
 *
 * With `--ignore-cgroups` gVisor creates no cgroup of its own; the whole sandbox lives in the scope
 * podman makes for conmon, and `--cgroup-parent` puts that scope in the container's slice. The slice
 * carries `MemoryMax`, `CPUQuota` and `TasksMax`, set before the container starts.
 *
 * ## A network per project
 *
 * Containers on one bridge reach each other, so two projects never share one. Each project gets
 * `snoutct-<project>` with a /28 of its own from the pool, its gateway at `.1`, and every private
 * range routed to a sink address on the bridge where the packet dies: the instance metadata
 * service, the host's VPC and every other project's /28 are unreachable, the project's own
 * containers and the public internet are not.
 *
 * The networks are IPv4 only, and the deny routes are IPv4 routes, so IPv6 is dropped outright at
 * the firewall (`egressRuleset`): whatever arrives from a project's bridge as IPv6 never leaves it.
 *
 * ## An allowlist per project, optional
 *
 * By default the public internet is open to a container, with the limits below. A project may set
 * an allowlist of destinations (addresses, ranges or host names, with ports or without); its
 * containers then reach those and nothing else. Host names are looked up by the runner, so the
 * firewall holds addresses (`EgressMembers`).
 */

import { createHash } from 'node:crypto';

/** A project's name: lower-case letters and digits. A container, network and unit name are built from it. */
const PROJECT = /^[a-z0-9]{1,40}$/;
/** A container's name: a URL segment and part of a container name. */
const CONTAINER = /^[a-z0-9][a-z0-9_-]{0,31}$/;

export function isProjectName(value: string): boolean {
	return PROJECT.test(value);
}

export function isContainerName(value: string): boolean {
	return CONTAINER.test(value);
}

/** The label on everything this runner makes, and the ones that say whose it is. */
export const LABEL = 'io.snoutdata.container';
export const LABEL_PROJECT = 'io.snoutdata.container.ref';
export const LABEL_NAME = 'io.snoutdata.container.name';
export const LABEL_SPEC = 'io.snoutdata.container.spec';

/** The runtime the engine's service must report, or nothing runs. */
export const RUNTIME = 'runsc-snoutct';

export function containerName(project: string, name: string): string {
	return `snoutct-${project}-${name}`;
}

export function networkName(project: string): string {
	return `snoutct-${project}`;
}

/**
 * The container's slice. A hyphen in a slice's name means "child of", so the container's own name
 * (which may hold hyphens) is hashed rather than written in.
 *
 * In a project's capsule (`capsule`, on SnoutData Cloud) it is a
 * child of the capsule, `snoutp-<project>.slice`, which the host agent caps at the project's one memory
 * figure: the container's own cap holds inside it, and the capsule holds the project's total.
 */
export function sliceName(project: string, name: string, capsule = false): string {
	const tag = createHash('sha256').update(name).digest('hex').slice(0, 10);
	return capsule ? `snoutp-${project}-c${tag}.slice` : `snoutct-${project}-c${tag}.slice`;
}

/**
 * What a container in a capsule runs with, so that at the capsule's limit the kernel takes it before
 * the project's database (the agent's `CAPSULE_OOM_SCORE_ADJ`).
 */
export const CAPSULE_OOM_SCORE_ADJ = 500;

// ------------------------------------------------------------------------------
// Addresses
// ------------------------------------------------------------------------------

function toNumber(address: string): number {
	const parts = address.split('.').map((part) => Number(part));
	if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
		throw new Error(`not an IPv4 address: ${address}`);
	}
	return ((parts[0] as number) * 2 ** 24 + (parts[1] as number) * 2 ** 16 + (parts[2] as number) * 2 ** 8 + (parts[3] as number)) >>> 0;
}

function toAddress(value: number): string {
	return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.');
}

export function parseCidr(cidr: string): { base: number; bits: number } {
	const [address, bits] = cidr.split('/');
	const size = Number(bits);
	if (!address || !Number.isInteger(size) || size < 0 || size > 32) {
		throw new Error(`not an IPv4 CIDR: ${cidr}`);
	}
	const mask = size === 0 ? 0 : (0xffffffff << (32 - size)) >>> 0;
	return { base: (toNumber(address) & mask) >>> 0, bits: size };
}

/** The ranges every container network sends to its sink. */
export const PRIVATE_PREFIXES = ['169.254.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'] as const;

export interface ProjectSubnet {
	readonly subnet: string;
	readonly gateway: string;
	/** The last usable address, held by nothing: denied traffic is routed here and dies. */
	readonly sink: string;
}

/**
 * The first /28 in `pool` that overlaps no existing network. Throws when the pool is full, which on
 * a /16 is 4,096 projects on one host.
 *
 * OVERLAPS, not equal bases: this podman is the pods' user's, so its networks are listed beside the
 * agent's, and the router's `snoutlr` (10.95.0.0/24, `hostServiceCompose.ts`) sits inside the default
 * pool. Comparing bases skipped only 10.95.0.0/28 and handed out 10.95.0.16/28 inside it, in the same
 * rootless network namespace (found 2026-10-30, read-only, before any host had both).
 */
export function allocateSubnet(pool: string, taken: readonly string[]): ProjectSubnet {
	const { base, bits } = parseCidr(pool);
	if (bits > 28) {
		throw new Error(`the pool ${pool} is smaller than one /28`);
	}
	const used = taken.flatMap((cidr) => {
		try {
			const one = parseCidr(cidr);
			return [{ start: one.base, end: one.base + 2 ** (32 - one.bits) }];
		} catch {
			return [];
		}
	});
	const count = 2 ** (28 - bits);
	for (let i = 0; i < count; i++) {
		const start = (base + i * 16) >>> 0;
		if (!used.some((range) => start < range.end && start + 16 > range.start)) {
			return { subnet: `${toAddress(start)}/28`, gateway: toAddress(start + 1), sink: toAddress(start + 14) };
		}
	}
	throw new Error(`no free /28 left in ${pool}`);
}

/** `podman network create` for a project's network, with the deny routes. */
export function networkArgs(project: string, subnet: ProjectSubnet): string[] {
	const args = ['network', 'create', '--subnet', subnet.subnet, '--gateway', subnet.gateway];
	for (const prefix of PRIVATE_PREFIXES) {
		args.push('--route', `${prefix},${subnet.sink}`);
	}
	args.push('--label', `${LABEL}=1`, '--label', `${LABEL_PROJECT}=${project}`, networkName(project));
	return args;
}

// ------------------------------------------------------------------------------
// The container
// ------------------------------------------------------------------------------

export interface Limits {
	readonly memoryMb: number;
	readonly cpuPercent: number;
	/** The project has a capsule on this host: each container's slice is made inside it (`sliceName`). */
	readonly capsule?: boolean;
}

export interface ContainerSpec {
	readonly name: string;
	/** `registry/repository@sha256:…` ideally; a tag is accepted and pulled as it is. */
	readonly image: string;
	/** The port the image listens on, also given to it as PORT unless env sets one. */
	readonly port: number;
	/** Where it is published on the host. Null: not published (it reaches out, nothing reaches in). */
	readonly hostPort: number | null;
	/** Bumped to make a container again from its image. */
	readonly restartGeneration?: number;
	readonly registry?: { readonly username: string; readonly password: string } | null;
	readonly env?: Readonly<Record<string, string>>;
	/** Its own memory in MB, when the manifest gives it one; else the project's `limits.memoryMb`. */
	readonly memoryMb?: number;
}

/** A container's memory: its own figure when it has one, else the project's. */
export function memoryOf(spec: Pick<ContainerSpec, 'memoryMb'>, limits: Limits): number {
	return spec.memoryMb ?? limits.memoryMb;
}

/** `systemctl --user set-property` for the container's slice, at the container's own memory when it has one. */
export function sliceArgs(project: string, spec: Pick<ContainerSpec, 'name' | 'memoryMb'>, limits: Limits): string[] {
	return [
		'--user',
		'set-property',
		'--runtime',
		sliceName(project, spec.name, limits.capsule === true),
		`MemoryMax=${memoryOf(spec, limits)}M`,
		'MemorySwapMax=0',
		`CPUQuota=${limits.cpuPercent}%`,
		'TasksMax=512'
	];
}

/** Everything the container is made from, hashed: equal and running means nothing to do. */
export function specHash(project: string, spec: ContainerSpec, limits: Limits, bind: readonly string[]): string {
	const env = Object.keys(spec.env ?? {})
		.sort()
		.map((key) => [key, spec.env?.[key]]);
	return createHash('sha256')
		.update(
			JSON.stringify([
				'snoutct-1',
				project,
				spec.name,
				spec.image,
				spec.port,
				spec.hostPort,
				spec.restartGeneration ?? 0,
				// The memory the container is made with: a container with no figure of its own, or one
				// equal to the project's, hashes as it did before containers had their own.
				memoryOf(spec, limits),
				limits.cpuPercent,
				bind,
				env,
				// Only in a capsule, so a container made before capsules hashes as it did and is left running.
				...(limits.capsule === true ? ['capsule'] : [])
			])
		)
		.digest('hex')
		.slice(0, 32);
}

/** `podman run`, without the env file's path and the names passed by environment. */
export function runArgs(input: {
	project: string;
	spec: ContainerSpec;
	hash: string;
	bind: readonly string[];
	envFile: string;
	passed: readonly string[];
	/** The project's capsule (`Limits.capsule`). */
	capsule?: boolean;
}): string[] {
	const { project, spec } = input;
	const args = [
		'run',
		'--detach',
		'--name',
		containerName(project, spec.name),
		'--hostname',
		spec.name,
		'--label',
		`${LABEL}=1`,
		'--label',
		`${LABEL_PROJECT}=${project}`,
		'--label',
		`${LABEL_NAME}=${spec.name}`,
		'--label',
		`${LABEL_SPEC}=${input.hash}`,
		'--cgroup-parent',
		sliceName(project, spec.name, input.capsule === true),
		...(input.capsule === true ? ['--oom-score-adj', String(CAPSULE_OOM_SCORE_ADJ)] : []),
		'--network',
		networkName(project),
		'--log-driver',
		'k8s-file',
		'--log-opt',
		'max-size=5mb',
		'--stop-timeout',
		'10'
	];
	if (spec.hostPort !== null) {
		for (const address of input.bind) {
			args.push('--publish', `${address}:${spec.hostPort}:${spec.port}`);
		}
	}
	args.push('--env-file', input.envFile);
	for (const name of input.passed) {
		args.push('--env', name);
	}
	args.push(spec.image);
	return args;
}

/** The registry an image is pulled from, as an auth file keys it. */
export function registryOf(image: string): string {
	const first = image.split('/')[0] ?? '';
	if (image.includes('/') && (first.includes('.') || first.includes(':') || first === 'localhost')) {
		return first.toLowerCase();
	}
	return 'docker.io';
}

// ------------------------------------------------------------------------------
// Egress: what a container may send, and what it did
// ------------------------------------------------------------------------------

/**
 * The limits on what a container SENDS, the same for every container on a host. The public
 * internet is open to it (that is the point of one), so these are about how much and how fast,
 * not where: enough for a client that keeps a few connections open, far short of a scan, a flood
 * or a mail run from our address.
 */
export interface EgressPolicy {
	/** New connections a container may open each second, sustained... */
	readonly newPerSecond: number;
	/** ...with this many at once before the rate applies. */
	readonly newBurst: number;
	/** Connections it opened that it may hold open at once. */
	readonly held: number;
	/** Bytes a second it may send on the connections it opened, sustained... */
	readonly bytesPerSecond: number;
	/** ...with this many at once before the rate applies. */
	readonly burstBytes: number;
	/** TCP ports it may never open a connection to. 25 is mail from server to server, and spam. */
	readonly closedPorts: readonly number[];
}

export const EGRESS_POLICY: EgressPolicy = {
	newPerSecond: 20,
	newBurst: 200,
	held: 1000,
	bytesPerSecond: 2 * 1024 * 1024,
	burstBytes: 8 * 1024 * 1024,
	closedPorts: [25]
};

/** The nftables table that holds it, in the network namespace the containers' bridges are in. */
export const EGRESS_TABLE = 'snoutct';

/**
 * The policy and the pool, hashed: written on the table, so a changed one is applied again. The
 * version moves with the table's SHAPE (2: the IPv6 drop and the allowlist's sets), so a runner
 * that adds a chain replaces an older runner's table rather than trusting it.
 */
export function egressFingerprint(pool: string, policy: EgressPolicy): string {
	return createHash('sha256').update(JSON.stringify(['snoutct-egress-2', pool, policy])).digest('hex').slice(0, 16);
}

/** One destination a restricted project may reach: its addresses, and its ports (none: any port). */
export interface AllowedDestination {
	/** IPv4 addresses or CIDRs. A host name is resolved before it gets here. */
	readonly cidrs: readonly string[];
	readonly ports: readonly number[];
}

/**
 * What the egress table holds that changes with the projects, rather than with the policy: every
 * project network's bridge (for the IPv6 drop), and the network of each project with an allowlist
 * together with what it may reach. Applied with the table, and on its own (`egressMembersScript`)
 * whenever it changes, so the table's counters are never zeroed for it.
 */
export interface EgressMembers {
	readonly bridges: readonly string[];
	readonly restricted: readonly { readonly subnet: string; readonly allow: readonly AllowedDestination[] }[];
}

export const NO_MEMBERS: EgressMembers = { bridges: [], restricted: [] };

/** A bridge's name as nft reads it: what netavark names them, nothing that could close the quote. */
const BRIDGE = /^[A-Za-z0-9_.-]{1,15}$/;

/** `a.b.c.d` or `a.b.c.d/n`, normalised to its network address: `1.2.3.4/24` is `1.2.3.0/24`. */
export function normaliseCidr(text: string): string {
	const { base, bits } = parseCidr(text.includes('/') ? text : `${text}/32`);
	return `${toAddress(base)}/${bits}`;
}

function contains(outer: string, inner: string): boolean {
	const a = parseCidr(outer);
	const b = parseCidr(inner);
	if (a.bits > b.bits) {
		return false;
	}
	const mask = a.bits === 0 ? 0 : (0xffffffff << (32 - a.bits)) >>> 0;
	return ((b.base & mask) >>> 0) === a.base;
}

/** The ranges with every one inside another taken out, sorted: the kernel refuses an element twice. */
function withoutOverlaps(cidrs: Iterable<string>): string[] {
	const unique = [...new Set([...cidrs].map(normaliseCidr))];
	return unique
		.filter((one) => !unique.some((other) => other !== one && contains(other, one)))
		.sort((x, y) => parseCidr(x).base - parseCidr(y).base || parseCidr(x).bits - parseCidr(y).bits);
}

/**
 * The three sets' elements, as nft writes them. Per restricted project: its own /28 to itself (its
 * containers reach each other), every destination with no port to any port, and each port of the
 * rest. Ranges inside another range for the same project and port are left out.
 */
export function egressElements(members: EgressMembers): {
	bridges: string[];
	restricted: string[];
	allowAny: string[];
	allowPort: string[];
} {
	const bridges = [...new Set(members.bridges)].filter((name) => BRIDGE.test(name)).sort();
	const restricted: string[] = [];
	const allowAny: string[] = [];
	const allowPort: string[] = [];
	for (const project of [...members.restricted].sort((a, b) => parseCidr(a.subnet).base - parseCidr(b.subnet).base)) {
		const subnet = normaliseCidr(project.subnet);
		restricted.push(subnet);
		const any = withoutOverlaps([subnet, ...project.allow.filter((one) => one.ports.length === 0).flatMap((one) => one.cidrs)]);
		for (const cidr of any) {
			allowAny.push(`${subnet} . ${cidr}`);
		}
		const byPort = new Map<number, string[]>();
		for (const one of project.allow) {
			for (const port of one.ports) {
				byPort.set(port, [...(byPort.get(port) ?? []), ...one.cidrs]);
			}
		}
		for (const port of [...byPort.keys()].sort((a, b) => a - b)) {
			// Already reachable on every port: listing it again for one would overlap.
			const kept = withoutOverlaps(byPort.get(port) ?? []).filter((cidr) => !any.some((outer) => contains(outer, cidr)));
			for (const cidr of kept) {
				allowPort.push(`${subnet} . ${cidr} . ${port}`);
			}
		}
	}
	return { bridges: bridges.map((name) => `"${name}"`), restricted, allowAny, allowPort };
}

/** The members, hashed: the runner applies them again only when this moves. */
export function egressMembersKey(members: EgressMembers): string {
	return createHash('sha256').update(JSON.stringify(egressElements(members))).digest('hex').slice(0, 16);
}

/**
 * The members on their own, as `nft -f` reads it: each set emptied and filled again in ONE
 * transaction, so no packet ever sees a restricted project half listed.
 */
export function egressMembersScript(members: EgressMembers): string {
	const elements = egressElements(members);
	const lines: string[] = [];
	for (const [set, values] of [
		['bridges', elements.bridges],
		['restricted', elements.restricted],
		['allow_any', elements.allowAny],
		['allow_port', elements.allowPort]
	] as const) {
		lines.push(`flush set inet ${EGRESS_TABLE} ${set}`);
		if (values.length > 0) {
			lines.push(`add element inet ${EGRESS_TABLE} ${set} { ${values.join(', ')} }`);
		}
	}
	return `${lines.join('\n')}\n`;
}

/**
 * The ruleset, as `nft -f` reads it. It replaces the table whole (creating it first so the delete
 * cannot fail), which also zeroes the counters; the runner reads them as deltas and survives that.
 *
 * It is ONE table beside netavark's, hooked into forwarding just before it, and it touches only
 * packets from the pool, so the pods' networks never meet it. Per container, keyed by its address:
 *
 *   - IPv6 from any project's bridge is dropped, forwarded or addressed to the namespace itself:
 *     the networks are IPv4 only and every rule below is an IPv4 rule, so IPv6 would pass them all.
 *     Matched by the bridge (`bridges`), since an IPv6 packet carries no address from the pool.
 *   - `sent`: everything it sent (packets, bytes), replies to its own callers included.
 *   - a project with an allowlist (`restricted`, by its /28): every packet it sends that is not a
 *     reply must be to an address it lists, on a port it lists (`allow_any`, `allow_port`), or it
 *     is refused and counted in `blocked`. Checked on every packet, not only a new connection, so a
 *     destination taken off the list is cut at once. Its own /28 is always listed.
 *   - a connection it OPENS (`ct direction original`, state new): refused when it is to a closed
 *     port, over the rate, or over the number it may hold; counted in `opened` when it is not.
 *     A UDP flow stays "new" until something answers, so a flood at a silent address is held to
 *     the same rate.
 *   - on what it opened, bytes over the bandwidth are dropped and counted in `throttled`.
 *   - `refused`: what it was refused. TCP gets a reset, so the client fails at once.
 *
 * Connections TO it (the front door's, websockets) are untouched: they began on the other side.
 */
export function egressRuleset(pool: string, policy: EgressPolicy = EGRESS_POLICY, members: EgressMembers = NO_MEMBERS): string {
	parseCidr(pool);
	const elements = egressElements(members);
	const counted = (name: string) => `\tset ${name} { type ipv4_addr; flags dynamic; counter; size 65536; }`;
	const listed = (name: string, type: string, values: readonly string[], interval: boolean) =>
		`\tset ${name} { type ${type};${interval ? ' flags interval;' : ''}${values.length > 0 ? ` elements = { ${values.join(', ')} };` : ''} }`;
	const lines = [
		`table inet ${EGRESS_TABLE}`,
		`delete table inet ${EGRESS_TABLE}`,
		`table inet ${EGRESS_TABLE} {`,
		`\tcomment "${egressFingerprint(pool, policy)}"`,
		counted('sent'),
		counted('opened'),
		counted('refused'),
		counted('throttled'),
		counted('blocked'),
		'\tset rate { type ipv4_addr; flags dynamic; timeout 1m; size 65536; }',
		'\tset bandwidth { type ipv4_addr; flags dynamic; timeout 1m; size 65536; }',
		'\tset held { type ipv4_addr; flags dynamic; size 65536; }',
		listed('bridges', 'ifname', elements.bridges, false),
		listed('restricted', 'ipv4_addr', elements.restricted, true),
		listed('allow_any', 'ipv4_addr . ipv4_addr', elements.allowAny, true),
		listed('allow_port', 'ipv4_addr . ipv4_addr . inet_service', elements.allowPort, true),
		'',
		'\tchain input {',
		'\t\ttype filter hook input priority filter - 10; policy accept;',
		'\t\tmeta nfproto ipv6 iifname @bridges counter drop',
		'\t}',
		'',
		'\tchain forward {',
		'\t\ttype filter hook forward priority filter - 10; policy accept;',
		'\t\tmeta nfproto ipv6 iifname @bridges counter drop',
		'\t\tmeta nfproto != ipv4 return',
		`\t\tip saddr != ${pool} return`,
		'\t\tupdate @sent { ip saddr }',
		'\t\tct direction reply return',
		'\t\tip saddr @restricted jump allowlist',
		'\t\tct state new jump open',
		`\t\tadd @bandwidth { ip saddr limit rate over ${policy.bytesPerSecond} bytes/second burst ${policy.burstBytes} bytes } update @throttled { ip saddr } drop`,
		'\t}',
		'',
		'\tchain allowlist {',
		'\t\tip saddr . ip daddr @allow_any return',
		'\t\tmeta l4proto { tcp, udp } ip saddr . ip daddr . th dport @allow_port return',
		'\t\tupdate @blocked { ip saddr }',
		'\t\tmeta l4proto tcp reject with tcp reset',
		'\t\treject with icmpx admin-prohibited',
		'\t}',
		'',
		'\tchain open {'
	];
	if (policy.closedPorts.length > 0) {
		lines.push(`\t\ttcp dport { ${policy.closedPorts.join(', ')} } jump refuse`);
	}
	lines.push(
		`\t\tadd @rate { ip saddr limit rate over ${policy.newPerSecond}/second burst ${policy.newBurst} packets } jump refuse`,
		`\t\tadd @held { ip saddr ct count over ${policy.held} } jump refuse`,
		'\t\tupdate @opened { ip saddr }',
		'\t}',
		'',
		'\tchain refuse {',
		'\t\tupdate @refused { ip saddr }',
		'\t\tmeta l4proto tcp reject with tcp reset',
		'\t\treject with icmpx admin-prohibited',
		'\t}',
		'}',
		''
	);
	return lines.join('\n');
}

/** One container's counters, as the kernel keeps them (they only grow, until the table is replaced). */
export interface EgressCounters {
	readonly sentBytes: number;
	readonly sentPackets: number;
	readonly opened: number;
	readonly refused: number;
	readonly throttledBytes: number;
	/** Packets refused because the project's allowlist does not name where they were going. */
	readonly blocked: number;
}

export const NO_EGRESS: EgressCounters = { sentBytes: 0, sentPackets: 0, opened: 0, refused: 0, throttledBytes: 0, blocked: 0 };

/**
 * `nft -j list table inet snoutct` read back: the table's fingerprint and each address's counters.
 * Null when the output is not that table.
 */
export function parseEgress(json: string): { fingerprint: string | null; counters: Map<string, EgressCounters> } | null {
	let doc: { nftables?: Record<string, unknown>[] };
	try {
		doc = JSON.parse(json) as { nftables?: Record<string, unknown>[] };
	} catch {
		return null;
	}
	if (!Array.isArray(doc.nftables)) {
		return null;
	}
	let fingerprint: string | null = null;
	let found = false;
	const counters = new Map<string, { -readonly [K in keyof EgressCounters]: EgressCounters[K] }>();
	for (const item of doc.nftables) {
		const table = item.table as { name?: string; comment?: string } | undefined;
		if (table?.name === EGRESS_TABLE) {
			found = true;
			fingerprint = typeof table.comment === 'string' ? table.comment : null;
		}
		const set = item.set as { name?: string; table?: string; elem?: { elem?: { val?: unknown; counter?: { packets?: number; bytes?: number } } }[] } | undefined;
		if (!set || set.table !== EGRESS_TABLE || !['sent', 'opened', 'refused', 'throttled', 'blocked'].includes(String(set.name))) {
			continue;
		}
		for (const entry of set.elem ?? []) {
			const address = entry.elem?.val;
			if (typeof address !== 'string') {
				continue;
			}
			const packets = Number(entry.elem?.counter?.packets ?? 0) || 0;
			const bytes = Number(entry.elem?.counter?.bytes ?? 0) || 0;
			const one = counters.get(address) ?? { ...NO_EGRESS };
			if (set.name === 'sent') {
				one.sentBytes = bytes;
				one.sentPackets = packets;
			} else if (set.name === 'opened') {
				one.opened = packets;
			} else if (set.name === 'refused') {
				one.refused = packets;
			} else if (set.name === 'blocked') {
				one.blocked = packets;
			} else {
				one.throttledBytes = bytes;
			}
			counters.set(address, one);
		}
	}
	return found ? { fingerprint, counters } : null;
}
