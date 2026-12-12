/**
 * Perpetual Runtime — device access control for accelerators (Phase 15.7,
 * experimental).
 *
 * cgroup v2 has no `devices.allow` file: device access is decided by a
 * `BPF_PROG_TYPE_CGROUP_DEVICE` program attached to the cgroup. This module
 * builds the allow list (pseudo devices plus exactly the GPUs or VFIO groups
 * assigned to the run) and hands it to a bring-your-own
 * {@link DeviceFilterLoader} that compiles and attaches the program.
 * Revoking narrows the list back to the pseudo devices, so a run loses its
 * accelerators without being killed.
 *
 * GPU and VFIO majors are dynamic: read them from `/proc/devices` with
 * {@link parseProcDevices}, never hard-code them (only NVIDIA's 195 and the
 * VFIO container's 10:196 are fixed).
 *
 * @module PerpetualDevices
 */

import { checkCgroupParent } from './cgroup';

/** One device rule: type, major, minor (`'*'` = any), and access (`r`, `w`, `m`). */
export interface DeviceRule {
  type: 'c' | 'b';
  major: number | '*';
  minor: number | '*';
  access: string;
}

/** Majors by driver name, from `/proc/devices`. */
export interface ProcDevices {
  char: Map<string, number>;
  block: Map<string, number>;
}

/** Parse `/proc/devices`. Unknown lines are ignored. */
export function parseProcDevices(text: string): ProcDevices {
  const out: ProcDevices = { char: new Map(), block: new Map() };
  let section: 'char' | 'block' | null = null;
  for (const raw of String(text ?? '').split('\n')) {
    const line = raw.trim();
    if (/^Character devices:$/i.test(line)) section = 'char';
    else if (/^Block devices:$/i.test(line)) section = 'block';
    else if (section) {
      const m = /^(\d{1,4})\s+(\S{1,64})$/.exec(line);
      if (m && !out[section].has(m[2])) out[section].set(m[2], Number(m[1]));
    }
  }
  return out;
}

/** Pseudo devices every process needs (the usual container defaults). */
export const BASE_DEVICE_RULES: readonly DeviceRule[] = Object.freeze([
  { type: 'c', major: 1, minor: 3, access: 'rwm' }, // /dev/null
  { type: 'c', major: 1, minor: 5, access: 'rwm' }, // /dev/zero
  { type: 'c', major: 1, minor: 7, access: 'rwm' }, // /dev/full
  { type: 'c', major: 1, minor: 8, access: 'rwm' }, // /dev/random
  { type: 'c', major: 1, minor: 9, access: 'rwm' }, // /dev/urandom
  { type: 'c', major: 5, minor: 0, access: 'rwm' }, // /dev/tty
  { type: 'c', major: 5, minor: 2, access: 'rwm' }, // /dev/ptmx
  { type: 'c', major: 136, minor: '*', access: 'rwm' }, // /dev/pts/*
] as DeviceRule[]);

const NVIDIA_MAJOR = 195;
const NVIDIACTL_MINOR = 255;
const VFIO_CONTAINER: DeviceRule = { type: 'c', major: 10, minor: 196, access: 'rw' };
const MAX_DEVICES = 64;

/** What a run may use besides the pseudo devices. */
export interface DeviceAssignment {
  /** NVIDIA GPU minors (`/dev/nvidiaN`) */
  nvidiaGpus?: number[];
  /** MIG capability minors under `/dev/nvidia-caps` */
  nvidiaCaps?: number[];
  /** VFIO group numbers (`/dev/vfio/N`) for passthrough devices */
  vfioGroups?: number[];
}

function minors(list: number[] | undefined, label: string, max: number): number[] {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.length > MAX_DEVICES) throw new TypeError(`${label} must be an array of at most ${MAX_DEVICES}`);
  for (const n of list) if (!Number.isInteger(n) || n < 0 || n > max) throw new TypeError(`${label} entries must be integers 0–${max}`);
  return [...new Set(list)].sort((a, b) => a - b);
}

/**
 * Build the device allow list for a run: the pseudo devices plus exactly the
 * assigned GPUs / VFIO groups. Throws when a needed driver is not in
 * `/proc/devices` (fail closed rather than guess a major).
 */
export function buildDeviceAllowList(procDevices: ProcDevices, assignment: DeviceAssignment = {}): DeviceRule[] {
  const rules: DeviceRule[] = BASE_DEVICE_RULES.map((r) => ({ ...r }));
  const gpus = minors(assignment.nvidiaGpus, 'nvidiaGpus', 254);
  const caps = minors(assignment.nvidiaCaps, 'nvidiaCaps', 1_048_575);
  const vfio = minors(assignment.vfioGroups, 'vfioGroups', 1_048_575);
  const major = (name: string): number => {
    const m = procDevices?.char?.get(name);
    if (m === undefined) throw new Error(`driver ${name} is not in /proc/devices`);
    return m;
  };
  if (gpus.length > 0) {
    for (const g of gpus) rules.push({ type: 'c', major: NVIDIA_MAJOR, minor: g, access: 'rw' });
    rules.push({ type: 'c', major: NVIDIA_MAJOR, minor: NVIDIACTL_MINOR, access: 'rw' });
    const uvm = procDevices?.char?.get('nvidia-uvm');
    if (uvm !== undefined) {
      rules.push({ type: 'c', major: uvm, minor: 0, access: 'rw' });
      rules.push({ type: 'c', major: uvm, minor: 1, access: 'rw' });
    }
  }
  if (caps.length > 0) {
    if (gpus.length === 0) throw new TypeError('nvidiaCaps need at least one nvidiaGpus entry');
    const m = major('nvidia-caps');
    for (const c of caps) rules.push({ type: 'c', major: m, minor: c, access: 'r' });
  }
  if (vfio.length > 0) {
    const m = major('vfio');
    rules.push({ ...VFIO_CONTAINER });
    for (const g of vfio) rules.push({ type: 'c', major: m, minor: g, access: 'rw' });
  }
  return rules;
}

/** Validate a rule list (used before handing it to a loader). */
export function checkDeviceRules(rules: readonly DeviceRule[]): DeviceRule[] {
  if (!Array.isArray(rules) || rules.length > MAX_DEVICES * 2) throw new TypeError('device rules must be an array');
  return rules.map((r) => {
    if (!r || (r.type !== 'c' && r.type !== 'b')) throw new TypeError('device rule type must be c or b');
    for (const k of ['major', 'minor'] as const) {
      const v = r[k];
      if (v !== '*' && (!Number.isInteger(v) || (v as number) < 0 || (v as number) > 1_048_575)) throw new TypeError(`device rule ${k} must be an integer or *`);
    }
    if (r.major === '*') throw new TypeError('device rule major must not be a wildcard');
    if (typeof r.access !== 'string' || !/^(?!.*(.).*\1)[rwm]{1,3}$/.test(r.access)) throw new TypeError('device rule access must be a subset of rwm');
    return { type: r.type, major: r.major, minor: r.minor, access: r.access };
  });
}

/** Bring-your-own loader that attaches a cgroup device program allowing exactly `rules`. */
export interface DeviceFilterLoader {
  apply(cgroupPath: string, rules: readonly DeviceRule[]): void | Promise<void>;
}

/** Applies and revokes per-run device allow lists. Experimental. */
export class DeviceCutoff {
  private readonly loader: DeviceFilterLoader;
  private readonly allowAnyRoot: boolean;

  constructor(options: { loader: DeviceFilterLoader; allowAnyRoot?: boolean }) {
    if (!options?.loader || typeof options.loader.apply !== 'function') throw new TypeError('DeviceCutoff: loader must implement apply');
    this.loader = options.loader;
    this.allowAnyRoot = options.allowAnyRoot === true;
  }

  /** Allow exactly `rules` in the cgroup. */
  async apply(cgroupPath: string, rules: readonly DeviceRule[]): Promise<void> {
    await this.loader.apply(checkCgroupParent(cgroupPath, this.allowAnyRoot), checkDeviceRules(rules));
  }

  /** Take every accelerator away; with `keepBase: false` even the pseudo devices. */
  async revoke(cgroupPath: string, options: { keepBase?: boolean } = {}): Promise<void> {
    await this.apply(cgroupPath, options.keepBase === false ? [] : BASE_DEVICE_RULES);
  }
}
