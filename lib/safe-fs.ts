/**
 * Link-safe file access for directories an agent may be able to write to.
 *
 * Name checks (`InputSanitizer.isPathInside`, `safeChildPath`) are lexical: a
 * symbolic link planted inside the directory still leads out of it, and a hard
 * link shares its contents with a file elsewhere. These helpers
 * decide on the file that is really opened:
 *
 * - {@link realPathOf} resolves links in every existing part of a path, so a
 *   containment check sees where the path actually leads.
 * - Reads refuse symbolic links and anything but a regular file.
 * - Writes never go through a link: a link at the target name is
 *   replaced by a new file, and the file it pointed to is left alone.
 *
 * @module SafeFs
 */

import {
  closeSync, constants, fchmodSync, fstatSync, ftruncateSync, lstatSync, openSync, readFileSync, readSync, realpathSync, unlinkSync, writeSync,
} from 'fs';
import { basename, dirname, join, resolve } from 'path';
import { InputSanitizer } from '../security';
import { isAsiEnforcing } from './asi/config';

const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
// A named pipe planted at the path must not block the open.
const NONBLOCK = constants.O_NONBLOCK ?? 0;
const COPY_CHUNK = 1024 * 1024;

/** Thrown when a path is, or leads through, a link that must not be followed. */
export class UnsafePathError extends Error {
  readonly code = 'UNSAFE_PATH';
  constructor(message: string) {
    super(message);
    this.name = 'UnsafePathError';
  }
}

function lstatOrNull(path: string): ReturnType<typeof lstatSync> | null {
  try {
    return lstatSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

/**
 * Where `path` really leads: links are resolved in every part that exists,
 * and the parts that do not exist yet are appended unchanged.
 *
 * @returns The real absolute path, or `null` when it cannot be resolved
 *   (a dangling link, a link loop, or no permission), which callers must refuse.
 */
export function realPathOf(path: string): string | null {
  const missing: string[] = [];
  let current = resolve(path);
  for (;;) {
    try {
      // The native call also expands Windows short names (`PACKAG~1.JSO`).
      return join(realpathSync.native(current), ...missing);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') return null;
      try {
        // The name exists but its target does not: a dangling link.
        if (lstatOrNull(current)) return null;
      } catch {
        return null;
      }
      const parent = dirname(current);
      if (parent === current) return null;
      missing.unshift(basename(current));
      current = parent;
    }
  }
}

/** Whether `path` is inside `base` after links are resolved in both. */
export function isRealPathInside(base: string, path: string): boolean {
  const realBase = realPathOf(base);
  const realPath = realPathOf(path);
  return realBase !== null && realPath !== null && InputSanitizer.isPathInside(realBase, realPath);
}

/**
 * Open an existing regular file for reading without following a symbolic
 * link. The opened descriptor is checked, not the name, so the file cannot be
 * swapped in between. Close the returned descriptor.
 *
 * @param opts.refuseHardLinks  Also refuse a file with other hard links
 *   (default: only under `ASI_STRICT_MODE=enforce`).
 * @throws UnsafePathError for a link or a non-regular file; the usual `fs` errors otherwise.
 */
export function openForRead(path: string, opts: { refuseHardLinks?: boolean } = {}): number {
  // Windows has no O_NOFOLLOW: refuse a link by name first, then compare identities below.
  if (lstatOrNull(path)?.isSymbolicLink()) throw new UnsafePathError(`${basename(path)} is a symbolic link`);
  const fd = openSync(path, constants.O_RDONLY | NOFOLLOW | NONBLOCK);
  try {
    verifyOpened(fd, path);
    if ((opts.refuseHardLinks ?? isAsiEnforcing()) && fstatSync(fd).nlink > 1) throw new UnsafePathError(`${basename(path)} has other hard links`);
    return fd;
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

/** The descriptor must be a regular file, and the one `path` names now. */
function verifyOpened(fd: number, path: string): void {
  const opened = fstatSync(fd, { bigint: true });
  const named = lstatSync(path, { bigint: true });
  if (!opened.isFile() || !named.isFile() || opened.ino !== named.ino || opened.dev !== named.dev) {
    throw new UnsafePathError(`${basename(path)} is not a regular file`);
  }
}

/** Read a UTF-8 file with {@link openForRead}. */
export function readTextFile(path: string, opts: { refuseHardLinks?: boolean } = {}): string {
  const fd = openForRead(path, opts);
  try {
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

/**
 * Open `path` for writing from the start, creating it if needed, and never
 * through a link: a symbolic link or hard link at that name is
 * removed and a new file takes its place. Close the returned descriptor.
 */
function openForWrite(path: string, mode: number): number {
  const existing = lstatOrNull(path);
  let createMode = mode;
  let replaced = false;
  if (existing && (existing.isSymbolicLink() || (existing.isFile() && Number(existing.nlink) > 1))) {
    if (existing.isFile()) createMode = Number(existing.mode) & 0o777;
    unlinkSync(path);
    replaced = true;
  }
  const exclusive = !existing || replaced ? constants.O_EXCL : 0;
  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | exclusive | NOFOLLOW | NONBLOCK, createMode);
  } catch (err) {
    // Another writer created it first: open that file under the same checks.
    if (!exclusive || (err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    fd = openSync(path, constants.O_WRONLY | NOFOLLOW | NONBLOCK);
  }
  try {
    verifyOpened(fd, path);
    if (fstatSync(fd).nlink > 1) throw new UnsafePathError(`${basename(path)} has other hard links`);
    if (replaced && process.platform !== 'win32') fchmodSync(fd, createMode);
    ftruncateSync(fd, 0);
    return fd;
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

function writeFully(fd: number, data: Buffer): void {
  let offset = 0;
  while (offset < data.length) offset += writeSync(fd, data, offset, data.length - offset);
}

/**
 * Write `data` to `path` without writing through a link.
 *
 * @param mode  Permissions for a newly created file (default 0o666, subject to the umask).
 */
export function writeFileNoLinks(path: string, data: string, mode: number = 0o666): void {
  const fd = openForWrite(path, mode);
  try {
    writeFully(fd, Buffer.from(data, 'utf8'));
  } finally {
    closeSync(fd);
  }
}

/** Copy a regular file without following a link at `from` or writing through one at `to`. */
export function copyFileNoLinks(from: string, to: string, opts: { refuseHardLinks?: boolean } = {}): void {
  const src = openForRead(from, opts);
  try {
    const dst = openForWrite(to, fstatSync(src).mode & 0o777);
    try {
      const buf = Buffer.allocUnsafe(COPY_CHUNK);
      for (let n = readSync(src, buf, 0, COPY_CHUNK, null); n > 0; n = readSync(src, buf, 0, COPY_CHUNK, null)) {
        writeFully(dst, buf.subarray(0, n));
      }
    } finally {
      closeSync(dst);
    }
  } finally {
    closeSync(src);
  }
}
