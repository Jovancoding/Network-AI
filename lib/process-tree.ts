/**
 * Ends a program together with the programs it started.
 *
 * A signal reaches one process only: ending `npm test` leaves the test
 * runner behind it alive. A program that was started by one that has already
 * ended, and has thereby detached itself, cannot be found this way; run
 * commands in a sandbox (`ISandboxRunner`) when that matters.
 *
 * @module ProcessTree
 */

import { spawnSync } from 'child_process';
import { readdirSync, readFileSync } from 'fs';
import { win32 } from 'path';
import { resolveProgram } from './program-path';

/** Parent of every process, or `null` when the system does not tell. */
function parents(): Map<number, number> | null {
  const out = new Map<number, number>();
  if (process.platform === 'linux') {
    let names: string[];
    try {
      names = readdirSync('/proc');
    } catch {
      return null;
    }
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      try {
        const stat = readFileSync(`/proc/${name}/stat`, 'utf8');
        // `pid (name) state ppid …`; the name may hold spaces and parentheses.
        out.set(Number(name), Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]));
      } catch {
        // It ended meanwhile.
      }
    }
    return out;
  }
  const program = resolveProgram('ps', { env: { PATH: '/bin:/usr/bin' } });
  if (program === null) return null;
  const ps = spawnSync(program, ['-A', '-o', 'pid=', '-o', 'ppid='], { encoding: 'utf8', timeout: 5_000, maxBuffer: 16 * 1024 * 1024 });
  if (ps.status !== 0) return null;
  for (const line of ps.stdout.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s*$/.exec(line);
    if (m) out.set(Number(m[1]), Number(m[2]));
  }
  return out;
}

function signal(pid: number, sig: NodeJS.Signals): boolean {
  try {
    return process.kill(pid, sig);
  } catch {
    return false;
  }
}

/** `root` and every process below it. */
function treeOf(root: number, parentOf: ReadonlyMap<number, number>): Set<number> {
  const children = new Map<number, number[]>();
  for (const [pid, parent] of parentOf) children.set(parent, [...(children.get(parent) ?? []), pid]);
  const tree = new Set([root]);
  // A set visits what is added while it is walked.
  for (const pid of tree) for (const child of children.get(pid) ?? []) tree.add(child);
  return tree;
}

/**
 * End `pid` and every program below it, at once and before this returns.
 *
 * @param pid  A child process of this one that has not been waited for yet, so that its number cannot belong to another program.
 * @returns Whether `pid` was signalled.
 */
export function killTree(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) throw new TypeError('killTree: invalid process id');
  if (process.platform === 'win32') {
    const program = win32.join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'taskkill.exe');
    const done = spawnSync(program, ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 5_000 });
    return done.status === 0 || signal(pid, 'SIGKILL');
  }
  // Stopped programs start no others, so look again until no new one appears.
  signal(pid, 'SIGSTOP');
  let tree = new Set([pid]);
  for (let round = 0; round < 20; round++) {
    const parentOf = parents();
    if (parentOf === null) break;
    const now = treeOf(pid, parentOf);
    const added = [...now].filter((p) => !tree.has(p));
    if (added.length === 0) break;
    for (const p of added) signal(p, 'SIGSTOP');
    tree = new Set([...tree, ...now]);
  }
  for (const p of tree) if (p !== pid) signal(p, 'SIGKILL');
  return signal(pid, 'SIGKILL');
}
