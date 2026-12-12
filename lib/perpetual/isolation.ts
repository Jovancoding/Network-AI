/**
 * Perpetual Runtime — isolation requirements and microVM teardown (Phase 15.2).
 *
 * Shared-kernel containers (runc, crun) and gVisor still sit on the host
 * kernel; a kernel bug reachable from the sandbox reaches the host. Work
 * a high-risk policy grants (the `elevated` tier, self-improvement,
 * financial egress) should therefore run in a microVM with its own kernel.
 * {@link assertRunnerIsolation} enforces that.
 *
 * {@link teardownMicroVm} is the ordered stop for a microVM run: close the
 * host relay first (no new lease traffic or egress), then halt the VMM's
 * cgroup (the VM stops executing even if the VMM ignores signals), then
 * function-level-reset any passed-through PCIe devices so a GPU or NIC
 * cannot keep running work queued by the guest.
 *
 * @module PerpetualIsolation
 */

import { writeFileSync } from 'fs';
import type { ISandboxRunner, SandboxIsolation } from './sandbox';
import type { RenewalPolicy } from './types';
import { isHighRiskPolicy } from './signing';

const RANK: Record<SandboxIsolation, number> = { 'shared-kernel': 0, gvisor: 1, microvm: 2 };

/** Isolation class of a runner; unset counts as `shared-kernel`. */
export function runnerIsolation(runner: Pick<ISandboxRunner, 'isolation'>): SandboxIsolation {
  const v = runner?.isolation;
  return v === 'microvm' || v === 'gvisor' ? v : 'shared-kernel';
}

/** Isolation a policy needs: `microvm` when high-risk, otherwise `shared-kernel`. */
export function requiredIsolation(policy: Pick<RenewalPolicy, 'scope' | 'financialDestinations'>): SandboxIsolation {
  return isHighRiskPolicy(policy) ? 'microvm' : 'shared-kernel';
}

/**
 * Throw unless `runner` isolates at least as strongly as `need` (a level,
 * or a policy whose risk decides it).
 */
export function assertRunnerIsolation(need: SandboxIsolation | Pick<RenewalPolicy, 'scope' | 'financialDestinations'>, runner: Pick<ISandboxRunner, 'isolation' | 'name'>): void {
  const required = typeof need === 'string' ? need : requiredIsolation(need);
  if (!(required in RANK)) throw new TypeError(`unknown isolation level "${String(required)}"`);
  const have = runnerIsolation(runner);
  if (RANK[have] < RANK[required]) {
    throw new Error(`sandbox runner ${runner?.name ?? '?'} provides ${have} isolation; ${required} is required${required === 'microvm' ? ' for high-risk work (use a Kata or Firecracker runner)' : ''}`);
  }
}

/** PCI address `domain:bus:device.function`, lowercase. */
export const PCI_BDF = /^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/;

/** One teardown step outcome. */
export interface TeardownStep {
  step: 'relay' | 'vmm-cgroup' | `pci-reset:${string}`;
  ok: boolean;
  detail?: string;
}

/** Options for {@link teardownMicroVm}. */
export interface MicroVmTeardownOptions {
  /** Close the host side of the guest relay (vsock or spool) */
  relay?: { close(): void | Promise<void> };
  /** Halt the VMM's cgroup, e.g. `() => haltCgroup(leaf).then(r => r.ok)` */
  vmmCgroup?: () => Promise<boolean | void>;
  /** PCIe functions passed through to the guest, as `0000:3b:00.0` */
  pciDevices?: readonly string[];
  /** Override the reset write (default writes `1` to `/sys/bus/pci/devices/<bdf>/reset`) */
  resetPci?: (bdf: string) => void | Promise<void>;
}

/** Result of {@link teardownMicroVm}; `ok` only when every step succeeded. */
export interface MicroVmTeardownResult {
  ok: boolean;
  steps: TeardownStep[];
}

function sysfsReset(bdf: string): void {
  writeFileSync(`/sys/bus/pci/devices/${bdf}/reset`, '1');
}

/**
 * Stop a microVM run in order: relay → VMM cgroup → PCIe function-level
 * reset. Every step runs even if an earlier one fails; the result says
 * which failed so the caller can latch and alert.
 */
export async function teardownMicroVm(options: MicroVmTeardownOptions): Promise<MicroVmTeardownResult> {
  const devices = options.pciDevices ?? [];
  if (!Array.isArray(devices) || devices.length > 32) throw new TypeError('teardownMicroVm: pciDevices must list at most 32 devices');
  for (const d of devices) if (typeof d !== 'string' || !PCI_BDF.test(d)) throw new TypeError(`teardownMicroVm: invalid PCI address "${String(d)}"`);
  const steps: TeardownStep[] = [];
  const run = async (step: TeardownStep['step'], fn: () => unknown): Promise<void> => {
    try {
      const r = await fn();
      steps.push(r === false ? { step, ok: false, detail: 'reported failure' } : { step, ok: true });
    } catch (err) {
      steps.push({ step, ok: false, detail: err instanceof Error ? err.message : String(err) });
    }
  };
  if (options.relay) await run('relay', () => options.relay!.close());
  if (options.vmmCgroup) await run('vmm-cgroup', () => options.vmmCgroup!());
  const reset = options.resetPci ?? sysfsReset;
  for (const bdf of devices) await run(`pci-reset:${bdf}`, () => reset(bdf));
  return { ok: steps.every((s) => s.ok), steps };
}
