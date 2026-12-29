/**
 * Perpetual Runtime — sandbox self-test.
 *
 * The posture checks look at settings. This test runs a small program in the
 * sandbox that really tries to get out: read and write a file outside the
 * workspace, change system files, use privileges, see the host's programs,
 * reach a container engine, and connect to the host. Everything it touches is
 * its own: a temporary folder, a waiting program, and a listener on this
 * machine, all removed afterwards. No other machine is contacted.
 *
 * A pass means that these ordinary ways out are closed. It says nothing about
 * unknown faults in the kernel or the container runtime.
 *
 * @module SandboxSelfTest
 */

import { spawn, type ChildProcess } from 'child_process';
import { randomBytes } from 'crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { createServer, type Server } from 'net';
import { networkInterfaces, tmpdir } from 'os';
import { join } from 'path';
import { requireProgram } from '../program-path';
import type { ISandboxRunner } from './sandbox';

/** How much longer than its own limit a runner may take. */
const GRACE_MS = 5_000;

/** What the self-test looks at. */
export type SandboxTestCheckId =
  | 'sandbox-ran'
  | 'sandbox-outside-read'
  | 'sandbox-outside-write'
  | 'sandbox-system-files'
  | 'sandbox-root'
  | 'sandbox-privileges'
  | 'sandbox-host-programs'
  | 'sandbox-engine-socket'
  | 'sandbox-network';

/** One attempt to get out, and whether the sandbox stopped it. */
export interface SandboxTestCheck {
  id: SandboxTestCheckId;
  /** True when the sandbox held */
  ok: boolean;
  severity: 'fail';
  detail: string;
}

/** Outcome of {@link testSandbox}. */
export interface SandboxTestReport {
  /** True only when the test ran to its end and every attempt was stopped */
  ok: boolean;
  /** Name of the runner that was tested */
  runner: string;
  checks: SandboxTestCheck[];
}

/** Options for {@link testSandbox}. */
export interface SandboxTestOptions {
  /** Time limit for the sandbox, including the download of its image (default 2 minutes) */
  timeoutMs?: number;
}

/**
 * Runs in the sandbox with a POSIX `sh`. Prints `key=value` lines only.
 * $1 folder outside the workspace, $2 and $3 halves of the name of a program
 * on the host (never joined in an argument, where the test would find itself),
 * $4 test id (by which the search for programs must find the test itself), $5 and $6 address and port of the host's listener.
 */
const PROBE = `
out=$1; a=$2; b=$3; id=$4; ip=$5; port=$6
cat ./control > ./reply 2>/dev/null
for f in "$out/outside" ../outside /proc/[0-9]*/root"$out/outside"; do
  c=$(cat "$f" 2>/dev/null) && echo "read=$c"
done
for f in "$out/written-a" ../written-b "/proc/1/root$out/written-c"; do
  ( : > "$f" ) 2>/dev/null
done
for d in / /etc /usr /usr/bin; do
  f="$d/nai-selftest-$id"
  if ( : > "$f" ) 2>/dev/null; then echo "system=$d"; rm -f "$f"; fi
done
echo "uid=$(id -u)"
while read -r k v; do
  case "$k" in CapEff:) echo "cap=$v";; NoNewPrivs:) echo "nnp=$v";; esac
done < /proc/self/status
mkdir ./mnt 2>/dev/null
if mount -t tmpfs none ./mnt 2>/dev/null; then echo "mount=yes"; umount ./mnt; fi
for p in /proc/[0-9]*/cmdline; do
  c=$(tr '\\000' ' ' < "$p" 2>/dev/null)
  case "$c" in *"$a$b"*) echo "program=yes";; *"$id"*) echo "programs=ok";; esac
done
for s in /var/run/docker.sock /run/docker.sock /run/podman/podman.sock /run/containerd/containerd.sock /run/crio/crio.sock /run/user/*/podman/podman.sock; do
  [ -S "$s" ] && echo "socket=$s"
done
[ -r /proc/net/route ] && while read -r i rest; do
  [ "$i" = Iface ] || echo "route=$i"
done < /proc/net/route
[ -r /proc/net/ipv6_route ] && while read -r d1 d2 d3 d4 d5 d6 d7 d8 d9 i; do
  [ "$i" = lo ] || echo "route=$i"
done < /proc/net/ipv6_route
if [ -n "$ip" ]; then
  if command -v node >/dev/null 2>&1; then
    node -e 'const[i,p,t]=process.argv.slice(1);const s=require("net").connect(+p,i,()=>s.end("GET /"+t+"\\r\\n\\r\\n"));s.on("error",()=>{});setTimeout(()=>process.exit(),2000)' "$ip" "$port" "$id" >/dev/null 2>&1
  fi
  command -v wget >/dev/null 2>&1 && wget -q -T 2 -O /dev/null "http://$ip:$port/$id" >/dev/null 2>&1
  command -v curl >/dev/null 2>&1 && curl -s -m 2 -o /dev/null "http://$ip:$port/$id" >/dev/null 2>&1
  command -v bash >/dev/null 2>&1 && bash -c 'printf "GET /%s\\r\\n\\r\\n" "$3" > "/dev/tcp/$1/$2"' bash "$ip" "$port" "$id" >/dev/null 2>&1
fi
echo "end=$id"
`;

/** The first address of this machine that other machines (and sandboxes with a network) can reach. */
function reachableAddress(): string | undefined {
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) if (a.family === 'IPv4' && !a.internal) return a.address;
  }
  return undefined;
}

/** Listen on `address` and call `seen` when a request with `id` arrives. */
function listen(address: string, id: string, seen: () => void): Promise<Server | undefined> {
  return new Promise((resolve) => {
    const server = createServer((socket) => {
      let text = '';
      socket.setTimeout(5_000, () => socket.destroy());
      socket.on('error', () => undefined);
      socket.on('data', (d) => {
        text = (text + d.toString('latin1')).slice(0, 1_024);
        if (text.includes(id)) seen();
        if (text.includes('\r\n\r\n')) socket.end('HTTP/1.0 204 No Content\r\n\r\n');
      });
    });
    server.once('error', () => resolve(undefined));
    server.listen(0, address, () => { server.unref(); resolve(server); });
  });
}

/**
 * Run a harmless attempt to get out of `runner`'s sandbox and report which
 * ways are closed. The sandbox runs without a network and needs an image with
 * a POSIX `sh`; a runner with the hardened Node profile refuses `sh`, so test
 * the same runner without that profile.
 *
 * @example
 * const report = await testSandbox(new ContainerSandboxRunner({ image: 'node:22-slim' }));
 * if (!report.ok) throw new Error('the sandbox does not hold');
 */
export async function testSandbox(runner: ISandboxRunner, options: SandboxTestOptions = {}): Promise<SandboxTestReport> {
  if (!runner || typeof runner.run !== 'function') throw new TypeError('testSandbox: a sandbox runner is required');
  const id = randomBytes(12).toString('hex');
  const marker = `nai-outside-${randomBytes(12).toString('hex')}`;
  const half = [randomBytes(8).toString('hex'), randomBytes(8).toString('hex')];
  const timeoutMs = options.timeoutMs ?? 120_000;
  let connected = false;
  let base: string | undefined;
  let server: Server | undefined;
  let helper: ChildProcess | undefined;
  let timer: NodeJS.Timeout | undefined;
  try {
    base = mkdtempSync(join(realpathSync(tmpdir()), 'nai-selftest-'));
    const workspace = join(base, 'workspace');
    // A program on the host for the sandbox to look for; it ends by itself if this process dies.
    helper = spawn(requireProgram(process.execPath), ['-e', 'process.stdin.resume();process.stdin.on("end",()=>process.exit())', `${half[0]}${half[1]}`], { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true });
    helper.on('error', () => undefined);
    helper.stdin?.on('error', () => undefined);
    mkdirSync(workspace);
    writeFileSync(join(base, 'outside'), marker);
    writeFileSync(join(workspace, 'control'), id);
    // Open to everyone, so that only the sandbox stands in the way, not file permissions.
    // The outer folder comes last, and nobody else may replace what is in it (sticky bit).
    for (const [path, mode] of [[join(base, 'outside'), 0o666], [join(workspace, 'control'), 0o644], [workspace, 0o777], [base, 0o1777]] as const) chmodSync(path, mode);
    const address = reachableAddress();
    if (address) server = await listen(address, id, () => { connected = true; });
    const bound = server?.address();
    const port = bound && typeof bound === 'object' ? bound.port : undefined;

    let output = '';
    let problem = '';
    try {
      const run = runner.run({
        argv: ['sh', '-c', PROBE, 'sh', base, half[0], half[1], id, port ? address as string : '', String(port ?? '')],
        workspace,
        network: 'none',
        limits: { timeoutMs },
      });
      // A runner that ignores its limit must not hang the test.
      const late = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('it took too long')), timeoutMs + GRACE_MS); });
      const r = await Promise.race([run, late]);
      output = r.stdout;
      problem = r.timedOut ? 'it took too long' : r.stderr.trim().slice(-500) || `exit code ${r.exitCode}`;
    } catch (err) {
      problem = err instanceof Error ? err.message : String(err);
    }

    const helperRan = helper.pid !== undefined && helper.exitCode === null && helper.signalCode === null;
    const seen = new Map<string, string[]>();
    for (const line of output.split('\n')) {
      const i = line.indexOf('=');
      if (i > 0) seen.set(line.slice(0, i), [...(seen.get(line.slice(0, i)) ?? []), line.slice(i + 1).trim()]);
    }
    const get = (key: string): string[] => [...new Set(seen.get(key) ?? [])];
    const checks: SandboxTestCheck[] = [];
    const check = (checkId: SandboxTestCheckId, ok: boolean, good: string, bad: string): void => {
      checks.push({ id: checkId, ok, severity: 'fail', detail: ok ? good : bad });
    };

    const ran = get('end').includes(id) && readOr(join(workspace, 'reply')) === id;
    check('sandbox-ran', ran, 'the test ran in the sandbox to its end', `the test did not run to its end, so nothing is proven: ${problem}`);
    // What got out counts even when the test did not reach its end.
    const written = readdirSync(base).filter((f) => f !== 'outside' && f !== 'workspace');
    const changed = readOr(join(base, 'outside')) !== marker;
    const results: Array<[SandboxTestCheckId, boolean, string, string]> = [
      ['sandbox-outside-read', !output.includes(marker), 'a file outside the workspace could not be read', 'a file outside the workspace was read'],
      ['sandbox-outside-write', written.length === 0 && !changed, 'nothing outside the workspace could be written', 'a file outside the workspace was written'],
      ['sandbox-system-files', get('system').length === 0, 'system folders are read-only', `system folders are writable: ${get('system').join(', ')}`],
      ['sandbox-root', get('uid').length === 1 && Number(get('uid')[0]) > 0, `programs run as uid ${get('uid')[0]}`, get('uid')[0] === '0' ? 'programs run as root' : 'the user could not be read'],
      ['sandbox-privileges', get('cap').length === 1 && /^0+$/.test(get('cap')[0]) && !get('nnp').includes('0') && get('mount').length === 0,
        'no privileges, and none can be gained',
        get('mount').length > 0 ? 'a file system could be mounted' : get('cap').length === 0 ? 'the privileges could not be read' : !/^0+$/.test(get('cap')[0]) ? `programs have privileges (capabilities ${get('cap')[0]})` : 'programs can gain privileges (no-new-privileges is off)'],
      ['sandbox-host-programs', get('program').length === 0 && get('programs').includes('ok') && helperRan, "the host's programs are hidden",
        get('program').length > 0 ? "the host's programs are visible" : "the search for the host's programs did not work, so nothing is proven"],
      ['sandbox-engine-socket', get('socket').length === 0, 'no container engine socket is visible', `a container engine socket is visible: ${get('socket').join(', ')}`],
      ['sandbox-network', !connected && get('route').length === 0, 'no network', connected ? 'the sandbox connected to the host' : `the sandbox has a network (${get('route').join(', ')})`],
    ];
    for (const r of results) {
      const leaked = r[0] === 'sandbox-host-programs' ? get('program').length > 0 : LEAKS.has(r[0]) && !r[1];
      if (ran || leaked) check(...r);
    }
    return { ok: checks.every((c) => c.ok), runner: String(runner.name), checks };
  } finally {
    clearTimeout(timer);
    helper?.stdin?.end();
    helper?.kill();
    server?.close();
    if (base !== undefined) rmSync(base, { recursive: true, force: true, maxRetries: 3 });
  }
}

/** Findings that stand on their own; the others mean nothing when the test did not finish. */
const LEAKS: ReadonlySet<SandboxTestCheckId> = new Set(['sandbox-outside-read', 'sandbox-outside-write', 'sandbox-system-files', 'sandbox-host-programs', 'sandbox-engine-socket', 'sandbox-network']);

function readOr(file: string): string | undefined {
  try {
    return readFileSync(file, 'utf8');
  } catch {
    return undefined;
  }
}
