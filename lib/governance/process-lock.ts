/**
 * A lock file that lets only one process write a file.
 *
 * @module GovernanceProcessLock
 */

import { closeSync, openSync, readFileSync, renameSync, statSync, unlinkSync, utimesSync, writeSync } from 'fs';
import { randomBytes } from 'crypto';
import { hostname } from 'os';

const LOCK_REFRESH_MS = 10_000;
export const LOCK_STALE_MS = 60_000;
/** A lock refreshed within this time is respected, whatever its process id says */
const LOCK_FRESH_MS = 25_000;

/** Files locked by this process. */
const openHere = new Set<string>();

/**
 * Only one process may write a file. The holder refreshes the time of the
 * lock file, so a lock that is not refreshed was left behind, whatever its
 * process id says: after a restart another program, or the same one in a
 * new container, can have the same one.
 */
export class ProcessLock {
  private readonly path: string;
  private readonly marker = `${process.pid}@${hostname()} ${randomBytes(12).toString('hex')}`;
  private readonly timer: ReturnType<typeof setInterval>;

  /**
   * @param lost  Called once when another process has taken the lock
   * @param inUse  Makes the error for a file that is in use
   */
  constructor(private readonly file: string, lost: () => void, inUse: (lock: string) => Error) {
    this.path = `${file}.lock`;
    if (openHere.has(file)) throw inUse(this.path);
    for (let attempt = 0; ; attempt++) {
      try {
        const fd = openSync(this.path, 'wx', 0o600);
        try {
          writeSync(fd, this.marker);
        } finally {
          closeSync(fd);
        }
        break;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
        if (attempt >= 3 || !this.removeStale()) throw inUse(this.path);
      }
    }
    openHere.add(file);
    let missing = 0;
    this.timer = setInterval(() => {
      // Twice in a row, because reading a file can fail for many reasons.
      missing = this.mine() ? 0 : missing + 1;
      if (missing >= 2) {
        clearInterval(this.timer);
        lost();
        return;
      }
      try {
        const now = new Date();
        utimesSync(this.path, now, now);
      } catch {
        // The next one may work; there is time for several.
      }
    }, LOCK_REFRESH_MS);
    this.timer.unref?.();
  }

  release(): void {
    clearInterval(this.timer);
    openHere.delete(this.file);
    try {
      if (this.mine()) unlinkSync(this.path);
    } catch {
      // It becomes stale by itself.
    }
  }

  private mine(): boolean {
    try {
      return readFileSync(this.path, 'utf8') === this.marker;
    } catch (err) {
      // Only a lock that is gone is lost; "too many open files" says nothing about it.
      return (err as NodeJS.ErrnoException).code !== 'ENOENT';
    }
  }

  /** Whether the lock is gone now. */
  private removeStale(): boolean {
    try {
      const holder = readFileSync(this.path, 'utf8');
      const age = Date.now() - statSync(this.path).mtimeMs;
      const [, pid, host] = /^(\d+)@(\S+) /.exec(holder) ?? [];
      let gone = age > LOCK_STALE_MS || age < -LOCK_STALE_MS || (holder === '' && age > 5_000);
      // On this machine there can be a faster answer: no such process, or this very one, which has not opened it.
      if (!gone && age > LOCK_FRESH_MS && pid && host === hostname()) gone = Number(pid) === process.pid || !alive(Number(pid));
      if (!gone) return false;
      // Moved away first: if another process was faster, this is its new lock, and it gets it back.
      const aside = `${this.path}.${randomBytes(6).toString('hex')}`;
      renameSync(this.path, aside);
      if (readFileSync(aside, 'utf8') !== holder) {
        renameSync(aside, this.path);
        return false;
      }
      unlinkSync(aside);
      return true;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code === 'ENOENT';
    }
  }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}
