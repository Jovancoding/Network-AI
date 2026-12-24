/**
 * Finds the program for a bare name (`git`) in `PATH`, and only there.
 *
 * Left to the operating system, a bare name can also come from the working
 * directory: Windows looks there first, and on Linux and macOS an empty or
 * relative `PATH` entry means the same. An agent that may write files in its
 * working directory could then choose the program that an allowed name starts.
 *
 * @module ProgramPath
 */

import { accessSync, constants, lstatSync, statSync } from 'fs';
import { posix, win32 } from 'path';

/** What {@link resolveProgram} looks at. The defaults are this process. */
export interface ResolveProgramOptions {
  /** Environment the program will get; its `PATH` is searched. Default: `process.env`. */
  env?: NodeJS.ProcessEnv;
  /** Default: `process.platform`. */
  platform?: NodeJS.Platform;
}

/**
 * `PATH` as `spawn` reads it. On Windows its name is case-insensitive, the
 * first one in sort order wins, and an environment without it means the one
 * of this process. Elsewhere such an environment means the system directories.
 */
function pathOf(env: NodeJS.ProcessEnv, windows: boolean): string {
  if (!windows) return env['PATH'] ?? '/usr/bin:/bin';
  const of = (e: NodeJS.ProcessEnv): string | undefined => {
    const key = Object.keys(e).filter((k) => k.toUpperCase() === 'PATH' && e[k] !== undefined).sort()[0];
    return key === undefined ? undefined : e[key];
  };
  return of(env) ?? of(process.env) ?? '';
}

/** A directory that does not depend on the working directory or, on Windows, on the current drive. */
function isFixed(dir: string, windows: boolean): boolean {
  return windows ? /^(?:[a-z]:[\\/]|[\\/]{2}[^\\/])/i.test(dir) : posix.isAbsolute(dir);
}

function isProgram(file: string, windows: boolean): boolean {
  try {
    if (!windows) {
      if (!statSync(file).isFile()) return false;
      accessSync(file, constants.X_OK);
      return true;
    }
    // `stat` fails on the app aliases of the Microsoft Store (`python.exe`), which do run.
    const st = lstatSync(file);
    if (!st.isSymbolicLink()) return !st.isDirectory();
  } catch {
    return false;
  }
  try {
    return !statSync(file).isDirectory();
  } catch {
    return true;
  }
}

/**
 * Absolute path of the program that `name` stands for, or `null` when no
 * fixed directory in `PATH` has it. A name with a directory in it
 * (`/usr/bin/git`, `./tool`) is returned as it is, because the caller chose
 * the place. A directory that `PATH` names absolutely is searched even when it
 * lies in the working directory. On Windows, `.com` and `.exe` are tried, as `spawn` does.
 *
 * @throws {TypeError} When `name` is empty or holds a NUL character.
 */
export function resolveProgram(name: string, options: ResolveProgramOptions = {}): string | null {
  if (typeof name !== 'string' || name.length === 0 || name.includes('\0')) throw new TypeError('resolveProgram: the program name is empty or invalid');
  const windows = (options.platform ?? process.platform) === 'win32';
  if (windows ? /[\\/]|^[a-z]:/i.test(name) : name.includes('/')) return name;
  if (windows && name.includes(':')) return null; // a stream of a file in the working directory
  const join = windows ? win32.join : posix.join;
  const names = windows ? [...(name.includes('.') ? [name] : []), `${name}.com`, `${name}.exe`] : [name];
  const list = pathOf(options.env ?? process.env, windows);
  // On Windows an entry may be quoted, and then hold a semicolon.
  const dirs = windows ? (list.match(/(?:"[^"]*"|[^;"])+/g) ?? []).map((d) => d.replace(/"/g, '').trim()) : list.split(':');
  for (const dir of dirs) {
    if (!isFixed(dir, windows)) continue;
    for (const n of names) {
      const file = join(dir, n);
      if (isProgram(file, windows)) return file;
    }
  }
  return null;
}

/**
 * {@link resolveProgram} for a call to `spawn`: throws the error that `spawn`
 * reports for a missing program (`code` is `ENOENT`), after `label` if given.
 */
export function requireProgram(name: string, options: ResolveProgramOptions = {}, label?: string): string {
  const file = resolveProgram(name, options);
  if (file !== null) return file;
  throw Object.assign(new Error(`${label === undefined ? '' : `${label}: `}spawn ${name} ENOENT`), { code: 'ENOENT', syscall: `spawn ${name}`, path: name });
}
