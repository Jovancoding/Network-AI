#!/usr/bin/env node
/**
 * network-ai CLI — full in-process control over blackboard, auth, budget, and audit.
 * Imports core classes directly (Option B: no server required).
 *
 * Usage:
 *   npx -y network-ai@12.0.0 <command> [options]
 *   network-ai <command> [options]      (after npm install -g network-ai)
 */

import { isAsiEnforcing } from '../lib/asi/config';
import { Command, Option } from 'commander';
import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';
import { spawn } from 'child_process';
import { requireProgram } from '../lib/program-path';

import { LockedBlackboard } from '../lib/locked-blackboard';
import { AuthGuardian } from '../index';
import { FederatedBudget } from '../lib/federated-budget';
import { EnvironmentManager } from '../lib/env-manager';
import { alarmStatus, emergencyStop, listAlarm, removeAlarm, setUpAlarm, undoEmergencyStop } from '../lib/host-guard';
import { detectAi, formatDetectorReport, trustDetected, untrustDetected } from '../lib/ai-detector';
import { ClaudeHookBridge, type DecoyAlert, type RefusalAlert } from '../lib/claude-hooks';
import { RISKY_KINDS, type RiskyKind } from '../lib/risky-commands';
import { listInstalledSkills, SkillApprovals, type CheckedSkill } from '../lib/installed-skills';
import { isSafeForSecrets } from '../lib/http-guards';
import {
  AuditTail,
  EgressProxy,
  FileConversationLog,
  listConversationLogs,
  readConversationLog,
  GuardedMatcher,
  HttpLeaseTransport,
  HttpSentryControl,
  LeaseAuthority,
  ROLE_SECRET_ENV,
  SENTRY_SECRET_ENV_PREFIX,
  Sentry,
  StateSnapshotter,
  blackboardPoisoningDetector,
  deniedAccessDetector,
  goalDriftDetector,
  guardedTouchDetector,
  keyIdOf,
  loadRoutes,
  observationFromAudit,
  promptInjectionDetector,
  readJsonFile,
  readKeyPair,
  readPublicKey,
  readBounded,
  Tpm2ToolsAnchor,
  Tpm2NvCounter,
  LeaseSupervisor,
  loadSupervisedRuns,
  hardenSeccompProfile,
  denylistSeccompProfile,
  loadSeccompProfile,
  seccompBlocksIoUring,
  seccompBlocksReuseportBpf,
  readRoleSecrets,
  signBudgetPolicy,
  signCheckpoint,
  signGuardedApproval,
  signPolicy,
  policyHash,
  runPostureChecks,
  testSandbox,
  ContainerSandboxRunner,
  checkLegacyShieldProfile,
  postureVerdict,
  formatPosture,
  POSTURE_CHECK_IDS,
  TripwireSet,
  tripwireDetector,
  CommandSigner,
  SignedQuoteVerifier,
  quorumActive,
  signCapabilityEval,
  isSigner,
  velocityDetector,
  writeKeyPair,
  writeSplitKeyPair,
  KeyObjectSigner,
  SplitHybridSigner,
  isHybridPublicKey,
  parsePostQuantumSeedPem,
  checkPostQuantumTls,
  formatPqTls,
  signKeyRotation,
  resolveRotatedKey,
} from '../lib/perpetual';
import type { ConsensusPolicy } from '../lib/asi/types';
import type { BudgetPolicy, CapabilityEval, PostureInput, RenewalPolicy, RotationRole, Signer, SignedKeyRotation, SignedPolicy, SigningKey } from '../lib/perpetual';
import { signQuarantineRelease } from '../lib/defence/quarantine';
import { newIncidentId, signEvidence, snapshotEvidence, verifyEvidence } from '../lib/defence/evidence';
import { createPrivateKey } from 'crypto';
import { packValue } from '../lib/plain-data';
import { randomBytes } from 'crypto';
import { DirectiveVerifier, EscalationClient, EscalationLedger, LedgerInUseError, MAX_DIRECTIVE_MS, signDirective, startEscalationServer, TELL_ABOUT, verifyLedgerFile, type DirectiveBody, type EscalationLedgerOptions, type EscalationMessage } from '../lib/governance';
import type { SecurityEvent } from '../lib/defence/siem';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const pkg = (() => {
  try { return require('../package.json'); } catch {
    return require('../../package.json');
  }
})() as { version: string; name: string };

// ── helpers ───────────────────────────────────────────────────────────────────

function resolveData(opts: { data?: string }): string {
  return path.resolve(opts.data ?? path.join(process.cwd(), 'data'));
}

function print(value: unknown, asJson: boolean): void {
  const obj = packValue(value).value;
  if (asJson) {
    console.log(JSON.stringify(obj, null, 2));
  } else if (typeof obj === 'string') {
    console.log(obj);
  } else {
    console.log(JSON.stringify(obj, null, 2));
  }
}

function die(msg: string): never {
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify({ error: msg }) + '\n');
  } else {
    process.stderr.write(`error: ${msg}\n`);
  }
  process.exit(1);
}

function tryParseJson(v: string): unknown {
  try { return JSON.parse(v); } catch { return v; }
}

// ── root program ──────────────────────────────────────────────────────────────

const program = new Command();

program
  .name('network-ai')
  .description('Network-AI CLI — full control over blackboard, auth, budget, and audit')
  .version(pkg.version, '-v, --version')
  .enablePositionalOptions()
  .addOption(new Option('--data <path>', 'path to data directory').default('./data'))
  .addOption(new Option('--env <name>', 'target environment (dev|st|sit|qa|sandbox|preprod|prod)'))
  .addOption(new Option('--json', 'output raw JSON (useful for piping)'))
  .addOption(new Option('--minimal', 'disable WAL, TTL sweep, and telemetry hooks (CI/test mode); also set via NETWORK_AI_MINIMAL=1'));

// ── bb (blackboard) ───────────────────────────────────────────────────────────

const bb = program.command('bb').description('Blackboard operations');

bb.command('get <key>')
  .description('Read a value from the blackboard')
  .action((key: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const entry = board.read(key);
    if (!entry) die(`key not found: ${key}`);
    print(g.json ? entry : entry.value, g.json);
  });

bb.command('set <key> <value>')
  .description('Write a value to the blackboard')
  .option('--agent <id>', 'source agent id', 'cli')
  .option('--ttl <seconds>', 'TTL in seconds', (v) => parseInt(v, 10))
  .action((key: string, value: string, opts: { agent: string; ttl?: number }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const entry = board.write(key, tryParseJson(value), opts.agent, opts.ttl);
    print(g.json ? entry : `✓ set ${key}`, g.json);
  });

bb.command('delete <key>')
  .description('Delete a key from the blackboard')
  .action((key: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const ok = board.delete(key);
    if (!ok) die(`key not found: ${key}`);
    print(g.json ? { deleted: key } : `✓ deleted ${key}`, g.json);
  });

bb.command('list')
  .description('List all keys on the blackboard')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const keys = board.listKeys();
    print(g.json ? keys : keys.length ? keys.join('\n') : '(empty)', g.json);
  });

bb.command('snapshot')
  .description('Dump full blackboard state as JSON')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const snap: Record<string, unknown> = {};
    for (const key of board.listKeys()) snap[key] = board.read(key);
    print(snap, true);
  });

bb.command('propose <key> <value>')
  .description('Propose a change and get back a change-id')
  .option('--agent <id>', 'source agent id', 'cli')
  .option('--ttl <seconds>', 'TTL in seconds', (v) => parseInt(v, 10))
  .option('--priority <0-3>', 'priority: 0=low 1=normal 2=high 3=critical', (v) => parseInt(v, 10) as 0 | 1 | 2 | 3)
  .action((key: string, value: string, opts: { agent: string; ttl?: number; priority?: 0 | 1 | 2 | 3 }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const changeId = board.propose(key, tryParseJson(value), opts.agent, opts.ttl, opts.priority);
    print(g.json ? { changeId } : `change-id: ${changeId}`, g.json);
  });

bb.command('commit <changeId>')
  .description('Validate and commit a proposed change')
  .option('--agent <id>', 'validator agent id', 'cli')
  .action((changeId: string, opts: { agent: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const valid = board.validate(changeId, opts.agent);
    if (!valid) die(`change ${changeId} has conflicts — run 'bb abort' to cancel`);
    const result = board.commit(changeId);
    if (!result.success) die(`commit failed: ${result.message}`);
    print(g.json ? result : `✓ committed ${changeId}: ${result.message}`, g.json);
  });

bb.command('abort <changeId>')
  .description('Abort a pending proposed change')
  .action((changeId: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const board = new LockedBlackboard(resolveData(g));
    const ok = board.abort(changeId);
    if (!ok) die(`change not found: ${changeId}`);
    print(g.json ? { aborted: changeId } : `✓ aborted ${changeId}`, g.json);
  });

// ── auth ──────────────────────────────────────────────────────────────────────

const auth = program.command('auth').description('Permission and token operations');

auth.command('token <agentId>')
  .description('Issue a permission token for an agent')
  .option('--resource <type>', 'resource type to grant', 'blackboard')
  .option('--justification <text>', 'justification text', 'CLI-issued token')
  .option('--scope <scope>', 'permission scope')
  .option('--why', 'show scoring breakdown (justification/trust/risk) before issuing')
  .action(async (agentId: string, opts: { resource: string; justification: string; scope?: string; why?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditPath = path.join(resolveData(g), 'audit_log.jsonl');
    const guardian = new AuthGuardian({ auditLogPath: auditPath });
    guardian.registerAgentTrust({ agentId, trustLevel: 1, allowedResources: [opts.resource] });

    if (opts.why) {
      const scoring = guardian.scoreRequest(agentId, opts.resource, opts.justification, opts.scope);
      if (g.json) {
        print(scoring, true);
      } else {
        console.log(`justification score (40%): ${(scoring.justificationScore * 100).toFixed(1)}%`);
        console.log(`trust score        (30%): ${(scoring.trustScore * 100).toFixed(1)}%`);
        console.log(`risk score         (30%): ${(scoring.riskScore * 100).toFixed(1)}% risk → ${((1 - scoring.riskScore) * 100).toFixed(1)}% contribution`);
        console.log(`weighted score:           ${(scoring.weightedScore * 100).toFixed(1)}%`);
        console.log(`verdict:                  ${scoring.approved ? 'APPROVED' : 'DENIED'}${scoring.reason ? ` — ${scoring.reason}` : ''}`);
        console.log('');
      }
    }

    const grant = await guardian.requestPermission(agentId, opts.resource, opts.justification, opts.scope);
    if (g.json) {
      print(grant, true);
    } else {
      console.log(`token:    ${grant.grantToken ?? '(none)'}`);
      console.log(`granted:  ${grant.granted}`);
      console.log(`expires:  ${grant.expiresAt ?? 'never'}`);
      if (!grant.granted && grant.reason) console.log(`reason:   ${grant.reason}`);
    }
  });

auth.command('revoke <token>')
  .description('Revoke a permission token')
  .action((token: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditPath = path.join(resolveData(g), 'audit_log.jsonl');
    const guardian = new AuthGuardian({ auditLogPath: auditPath });
    guardian.revokeToken(token);
    print(g.json ? { revoked: token } : `✓ revoked`, g.json);
  });

auth.command('check <token> <permission>')
  .description('Check if a token grants a permission (exits 0=yes, 1=no)')
  .action((token: string, permission: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditPath = path.join(resolveData(g), 'audit_log.jsonl');
    const guardian = new AuthGuardian({ auditLogPath: auditPath });
    const valid = guardian.validateToken(token);
    const violation = valid ? guardian.enforceRestrictions(token, { type: permission }) : 'invalid or expired token';
    const allowed = valid && violation === null;
    print(
      g.json ? { allowed, permission, reason: violation ?? null } : (allowed ? `✓ allowed` : `✗ denied: ${violation}`),
      g.json,
    );
    process.exit(allowed ? 0 : 1);
  });

// ── budget ────────────────────────────────────────────────────────────────────

const budgetCmd = program.command('budget').description('Token budget operations');

budgetCmd.command('status [agentId]')
  .description('Show token budget status')
  .option('--ceiling <n>', 'total token ceiling', (v) => parseInt(v, 10))
  .action((agentId: string | undefined, opts: { ceiling?: number }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const ceiling = opts.ceiling ?? 100_000;
    const fed = new FederatedBudget({ ceiling });
    if (agentId) {
      const spent = fed.getAgentSpent(agentId);
      const snap = { agentId, spent, remaining: fed.remaining(), ceiling: fed.getCeiling() };
      print(g.json ? snap : `agent:     ${agentId}\nspent:     ${snap.spent}\nremaining: ${snap.remaining}\nceiling:   ${snap.ceiling}`, g.json);
    } else {
      const snap = { totalSpent: fed.getTotalSpent(), remaining: fed.remaining(), ceiling: fed.getCeiling(), byAgent: fed.getSpendLog() };
      print(g.json ? snap : `total-spent: ${snap.totalSpent}\nremaining:   ${snap.remaining}\nceiling:     ${snap.ceiling}`, g.json);
    }
  });

budgetCmd.command('set-ceiling <amount>')
  .description('Update the token ceiling')
  .action((amount: string, _opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const n = parseInt(amount, 10);
    if (isNaN(n) || n <= 0) die('amount must be a positive integer');
    const fed = new FederatedBudget({ ceiling: n });
    fed.setCeiling(n);
    print(g.json ? { ceiling: n } : `✓ ceiling set to ${n}`, g.json);
  });

// ── audit ─────────────────────────────────────────────────────────────────────

const auditCmd = program.command('audit').description('Audit log operations');

function getAuditLogPath(dataDir: string): string {
  return path.join(dataDir, 'audit_log.jsonl');
}

auditCmd.command('log')
  .description('Print audit log entries')
  .option('--limit <n>', 'show last N entries', (v) => parseInt(v, 10))
  .action((opts: { limit?: number }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const logFile = getAuditLogPath(resolveData(g));
    if (!fs.existsSync(logFile)) die(`audit log not found: ${logFile}`);
    const lines = fs.readFileSync(logFile, 'utf-8').trim().split('\n').filter(Boolean);
    const slice = opts.limit ? lines.slice(-opts.limit) : lines;
    if (g.json) {
      console.log(JSON.stringify(slice.map(l => { try { return JSON.parse(l); } catch { return l; } }), null, 2));
    } else {
      if (slice.length === 0) { console.log('(no entries)'); return; }
      slice.forEach(l => console.log(l));
    }
  });

auditCmd.command('tail')
  .description('Live-stream new audit log entries (Ctrl+C to stop)')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const logFile = getAuditLogPath(resolveData(g));
    if (!fs.existsSync(logFile)) die(`audit log not found: ${logFile}`);
    let size = fs.statSync(logFile).size;
    console.log(`tailing ${logFile} — Ctrl+C to stop`);
    const interval = setInterval(() => {
      try {
        // Open fd first, then fstat the descriptor — eliminates TOCTOU (CWE-367)
        const fd = fs.openSync(logFile, 'r');
        try {
          const newSize = fs.fstatSync(fd).size;
          if (newSize > size) {
            const buf = Buffer.alloc(newSize - size);
            fs.readSync(fd, buf, 0, buf.length, size);
            buf.toString('utf-8').trim().split('\n').filter(Boolean).forEach(l => console.log(l));
            size = newSize;
          }
        } finally {
          fs.closeSync(fd);
        }
      } catch { /* file may be briefly locked */ }
    }, 500);
    process.on('SIGINT', () => { clearInterval(interval); process.exit(0); });
  });

auditCmd.command('clear')
  .description('Clear the audit log (prompts for confirmation)')
  .option('--yes', 'skip confirmation prompt')
  .action(async (opts: { yes?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const logFile = getAuditLogPath(resolveData(g));
    if (!opts.yes) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      const answer = await new Promise<string>(r => rl.question(`Clear ${logFile}? [y/N] `, r));
      rl.close();
      if (answer.toLowerCase() !== 'y') { console.log('Aborted.'); return; }
    }
    fs.writeFileSync(logFile, '');
    print(g.json ? { cleared: logFile } : `✓ cleared ${logFile}`, g.json);
  });

// ── env (environment management) ──────────────────────────────────────────────

const envCmd = program.command('env').description('Multi-environment management (isolation, promotion, backup)');

envCmd.command('init')
  .description('Scaffold an environment data directory (all 7 envs if no --env given)')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    const mgr = new EnvironmentManager(resolveData(g));
    if (g.env) {
      mgr.init(g.env);
      print(g.json ? { initialized: g.env } : `✓ initialized env '${g.env}'`, g.json);
    } else {
      mgr.initAll();
      print(g.json ? { initialized: mgr.getChain().concat(['sandbox']) } : `✓ all environments initialized`, g.json);
    }
  });

envCmd.command('list')
  .description('List all environments with existence and key count')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    const mgr = new EnvironmentManager(resolveData(g));
    const envs = mgr.list();
    if (g.json) {
      print(envs, true);
    } else {
      const lines = envs.map(e => `${e.name.padEnd(10)} ${e.exists ? '✓' : '✗'} (${e.keyCount} keys)`);
      console.log(lines.join('\n'));
    }
  });

envCmd.command('chain')
  .description('Show the configured promotion chain')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const mgr = new EnvironmentManager(resolveData(g));
    const chain = mgr.getChain();
    print(g.json ? chain : chain.join(' → '), g.json);
  });

envCmd.command('diff')
  .description('Compare config artefacts between two environments')
  .requiredOption('--from <env>', 'source environment')
  .requiredOption('--to <env>', 'target environment')
  .action((opts: { from: string; to: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const mgr = new EnvironmentManager(resolveData(g));
    const result = mgr.diff(opts.from, opts.to);
    if (g.json) {
      print(result, true);
    } else if (result.differences.length === 0) {
      console.log(`No differences between '${opts.from}' and '${opts.to}'`);
    } else {
      for (const d of result.differences) {
        const sym = d.status === 'added' ? '+' : d.status === 'removed' ? '-' : '~';
        console.log(`  ${sym} ${d.file} (${d.status})`);
      }
    }
  });

envCmd.command('promote')
  .description('Promote config artefacts one step up the chain')
  .requiredOption('--from <env>', 'source environment')
  .requiredOption('--to <env>', 'target environment')
  .option('--confirmed-by <name>', 'required for preprod gate')
  .option('--approved-by <name>', 'required for prod gate')
  .action((opts: { from: string; to: string; confirmedBy?: string; approvedBy?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const mgr = new EnvironmentManager(resolveData(g));
    try {
      const result = mgr.promote(opts.from, opts.to, {
        confirmedBy: opts.confirmedBy,
        approvedBy: opts.approvedBy,
      });
      print(g.json ? result : `✓ promoted ${opts.from} → ${opts.to} (${result.configsCopied.length} configs copied)`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

// ── env backup subcommand group ───────────────────────────────────────────────

const envBackup = envCmd.command('backup').description('Backup management for an environment');

envBackup.command('create')
  .description('Create a backup of the environment data directory (alias: network-ai env backup)')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    if (!g.env) die('--env <name> is required for backup create');
    const mgr = new EnvironmentManager(resolveData(g));
    const result = mgr.backup(g.env);
    print(g.json ? result : `✓ backup created: ${result.backupId} (${result.filesCount} files)`, g.json);
  });

envBackup.command('list')
  .description('List available backups for an environment')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    if (!g.env) die('--env <name> is required for backup list');
    const mgr = new EnvironmentManager(resolveData(g));
    const backups = mgr.listBackups(g.env);
    if (g.json) {
      print(backups, true);
    } else if (backups.length === 0) {
      console.log('(no backups)');
    } else {
      for (const b of backups) {
        console.log(`  ${b.backupId}  ${b.timestamp}  ${(b.sizeBytes / 1024).toFixed(1)} KB`);
      }
    }
  });

envBackup.command('restore')
  .description('Restore an environment from a backup')
  .option('--backup <id>', 'backup ID to restore')
  .option('--latest', 'restore the most recent backup')
  .action((opts: { backup?: string; latest?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    if (!g.env) die('--env <name> is required for backup restore');
    if (!opts.backup && !opts.latest) die('provide --backup <id> or --latest');
    const mgr = new EnvironmentManager(resolveData(g));
    let backupId = opts.backup;
    if (opts.latest) {
      const backups = mgr.listBackups(g.env);
      if (backups.length === 0) die(`no backups found for env '${g.env}'`);
      backupId = backups[0].backupId;
    }
    try {
      const result = mgr.restore(g.env, backupId!);
      print(g.json ? result : `✓ restored ${result.filesRestored} files from backup '${result.backupId}'`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

envBackup.command('prune')
  .description('Remove old backups, keeping the N most recent')
  .requiredOption('--keep <n>', 'number of backups to retain', (v) => parseInt(v, 10))
  .action((opts: { keep: number }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    if (!g.env) die('--env <name> is required for backup prune');
    const mgr = new EnvironmentManager(resolveData(g));
    const deleted = mgr.pruneBackups(g.env, opts.keep);
    print(g.json ? { deleted } : `✓ pruned ${deleted} backup(s), keeping ${opts.keep}`, g.json);
  });

// ── escalations ─────────────────────────────────────────────────────────────

const LEDGER_SECRET_ENV = 'NETWORK_AI_LEDGER_SECRET';
const LEDGER_OPERATOR_ENV = 'NETWORK_AI_LEDGER_OPERATOR_SECRET';
const LEDGER_MONITOR_PREFIX = 'NETWORK_AI_LEDGER_MONITOR_SECRET_';
const LEDGER_AGENT_PREFIX = 'NETWORK_AI_LEDGER_AGENT_SECRET_';
/** An agent's own secret, where the agent runs */
const LEDGER_AGENT_ENV = 'NETWORK_AI_LEDGER_AGENT_SECRET';

function ledgerSecret(): string {
  const secret = process.env[LEDGER_SECRET_ENV];
  if (!secret || secret.length < 32) die(`set ${LEDGER_SECRET_ENV} (at least 32 characters)`);
  return secret;
}

function namedSecrets(prefix: string): Record<string, string> {
  return Object.fromEntries(Object.entries(process.env).filter((e): e is [string, string] => e[0].startsWith(prefix) && !!e[1]).map(([k, v]) => [k.slice(prefix.length).toLowerCase(), v]));
}

/** Run the operator's delivery program with the message on its standard input. No shell is involved. */
function notifyWith(program: string, args: readonly string[]): (m: EscalationMessage) => Promise<void> {
  return (m) => new Promise((done, failed) => {
    // Without the ledger's own secrets.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('NETWORK_AI_LEDGER_')));
    const child = spawn(requireProgram(program, { env }), [...args], { argv0: program, stdio: ['pipe', 'ignore', 'inherit'], windowsHide: true, timeout: 25_000, env });
    child.on('error', failed);
    child.on('close', (code) => (code === 0 ? done() : failed(new Error(`${path.basename(program)} exited with ${code}`))));
    child.stdin.on('error', () => undefined);
    child.stdin.end(JSON.stringify(m));
  });
}

const escalationsCmd = program.command('escalations').description('Escalation ledger: monitors report to you, agents can tell you something, and nobody can silence them');

escalationsCmd.command('serve')
  .description(`Run the ledger and write every entry as a JSON line to standard output, for your SIEM (secrets from ${LEDGER_SECRET_ENV}, ${LEDGER_OPERATOR_ENV}, ${LEDGER_MONITOR_PREFIX}<NAME>, ${LEDGER_AGENT_PREFIX}<NAME>)`)
  .requiredOption('--operator-pub <file>', 'operator public key; only its mutes count')
  .requiredOption('--notify-cmd <program>', 'program that delivers a message to you; gets it as JSON on standard input and must exit with 0')
  .option('--notify-arg <args...>', 'arguments for --notify-cmd')
  .requiredOption('--file <file>', 'ledger file, in a directory that agents can neither read nor write')
  .option('--expect-head <seq:hash>', 'newest entry your SIEM received (details.ledgerSeq and details.ledgerHash); refuse to start when it is missing')
  .option('--no-reminders', 'do not repeat critical alerts that you have not confirmed; they stay in the digest')
  .option('--pause-after <minutes>', 'pause the agent named in a critical report when nobody confirms it for this long (1 to 1440); needs a PauseGuard where the agents run (default: off)', (v) => Number(v))
  .option('--watch-monitors <names...>', 'tell you when one of these monitors has stopped; they have to sign in regularly')
  .option('--silent-after <minutes>', 'how long a watched monitor may be silent (1 to 1440, default 5)', (v) => Number(v))
  .option('--port <n>', 'port', (v) => parseInt(v, 10), 4714)
  .option('--host <host>', 'bind address (default: loopback)')
  .option('--allow-remote', 'allow another address than loopback; put TLS in front of it')
  .action(async (opts: { operatorPub: string; notifyCmd: string; notifyArg?: string[]; file: string; expectHead?: string; reminders: boolean; pauseAfter?: number; watchMonitors?: string[]; silentAfter?: number; port: number; host?: string; allowRemote?: boolean }) => {
    try {
      const file = path.resolve(opts.file);
      const operatorSecret = process.env[LEDGER_OPERATOR_ENV];
      if (!operatorSecret) die(`set ${LEDGER_OPERATOR_ENV}`);
      const monitors = namedSecrets(LEDGER_MONITOR_PREFIX);
      const watched = (opts.watchMonitors ?? []).map((name) => name.toLowerCase());
      if (opts.silentAfter !== undefined && watched.length === 0) die('--silent-after needs --watch-monitors');
      for (const name of watched) if (!Object.prototype.hasOwnProperty.call(monitors, name)) die(`--watch-monitors: ${name} has no secret (${LEDGER_MONITOR_PREFIX}${name.toUpperCase()})`);
      const notify = notifyWith(opts.notifyCmd, opts.notifyArg ?? []);
      // The forwarder behind the pipe can end or hang. The ledger goes on without it, and you hear about it.
      let forwarding = true;
      const lost = (why: string): void => {
        if (!forwarding) return;
        forwarding = false;
        const text = `[CRITICAL] The escalation ledger cannot write to standard output (${why}). Entries no longer reach your SIEM; they are still recorded. Restart the ledger and its forwarder.`;
        process.stderr.write(`${text}\n`);
        running?.notice(text);
      };
      let running: EscalationLedger | undefined;
      process.stdout.on('error', (err) => lost(err.message));
      // With 2>&1 this is the same broken pipe.
      process.stderr.on('error', () => undefined);
      const options: EscalationLedgerOptions = {
        file, secret: ledgerSecret(), directives: new DirectiveVerifier({ operatorKeys: [readPublicKey(opts.operatorPub)] }), notify,
        ...(opts.expectHead ? { expectHead: parseHead(opts.expectHead) } : {}),
        reminders: opts.reminders,
        ...(opts.pauseAfter !== undefined ? { pauseAfterMs: Math.round(opts.pauseAfter * 60_000) } : {}),
        ...(watched.length > 0 ? { watchMonitors: { names: watched, silentAfterMs: Math.round((opts.silentAfter ?? 5) * 60_000) } } : {}),
        siem: { record: (e: SecurityEvent) => {
          if (process.stdout.writableLength > 16 * 1024 * 1024) lost('nobody reads it');
          if (forwarding) process.stdout.write(`${JSON.stringify(e)}\n`);
        } },
      };
      let ledger: EscalationLedger | undefined;
      for (let tries = 0; !ledger; tries++) {
        try {
          ledger = new EscalationLedger(options);
        } catch (err) {
          // After a crash the lock of the last run needs up to a minute to expire.
          if (!(err instanceof LedgerInUseError) || tries >= 14) throw err;
          if (tries === 0) process.stderr.write(`${err.message}; waiting\n`);
          await new Promise((r) => setTimeout(r, 5_000));
        }
      }
      const open = ledger;
      running = open;
      const server = startEscalationServer(ledger, { port: opts.port, host: opts.host, allowRemote: opts.allowRemote === true, secrets: { operator: operatorSecret, monitors, agents: namedSecrets(LEDGER_AGENT_PREFIX) } });
      server.on('error', (err) => die(err.message));
      ledger.start();
      server.on('listening', () => {
        const { seq, hash } = open.head();
        process.stderr.write(`✓ escalation ledger on ${opts.host ?? '127.0.0.1'}:${opts.port} → ${file} (entry ${seq}, ${hash.slice(0, 16)}…)\n`);
      });
      const stop = (): void => { server.close(); void open.close().then(() => process.exit(0)); };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

function parseHead(v: string): { seq: number; hash: string } {
  const m = /^(\d{1,15}):([0-9a-f]{64})$/.exec(v);
  if (!m) die('--expect-head must be <seq>:<64 hex characters>');
  return { seq: Number(m[1]), hash: m[2]! };
}

escalationsCmd.command('verify')
  .description(`Check a ledger file for changed, missing, or added entries (chain key from ${LEDGER_SECRET_ENV}). Exits 1 on a problem.`)
  .requiredOption('--file <file>', 'ledger file')
  .option('--expect-head <seq:hash>', 'newest entry your SIEM received; without it, entries cut off at the end cannot be noticed')
  .action((opts: { file: string; expectHead?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    try {
      const r = verifyLedgerFile(opts.file, ledgerSecret(), opts.expectHead ? parseHead(opts.expectHead) : undefined);
      print(g.json ? r : r.problem ? `✗ ${r.problem}` : `✓ ${r.entries} entries intact, newest ${r.head.seq}:${r.head.hash}`, g.json);
      if (r.problem) process.exit(1);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

escalationsCmd.command('sign-mute <group>')
  .description('Sign a mute for one escalation group with the operator key; everything stays recorded and in the digest')
  .requiredOption('--hours <n>', 'how long (at most 168, or 24 with --include-critical)', (v) => Number(v))
  .requiredOption('--issuer <name>', 'your name')
  .option('--include-critical', 'also hold back critical reports')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the directive to a new file instead of printing it')
  .action((group: string, opts: { hours: number; issuer: string; includeCritical?: boolean; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }) => {
    try {
      const signed = signDirective({ issuer: opts.issuer, ttlMs: Math.round(opts.hours * 3_600_000), body: { kind: 'mute', group, ...(opts.includeCritical ? { includeCritical: true as const } : {}) } }, operatorKeyFrom(opts));
      if (opts.out) fs.writeFileSync(path.resolve(opts.out), `${JSON.stringify(signed, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
      else print(signed, true);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

escalationsCmd.command('sign-revoke <directiveId>')
  .description('Sign the early end of a mute or another directive with the operator key')
  .requiredOption('--issuer <name>', 'your name')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the directive to a new file instead of printing it')
  .action((target: string, opts: { issuer: string; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }) => {
    try {
      const signed = signDirective({ issuer: opts.issuer, ttlMs: MAX_DIRECTIVE_MS.revoke, body: { kind: 'revoke', target } }, operatorKeyFrom(opts));
      if (opts.out) fs.writeFileSync(path.resolve(opts.out), `${JSON.stringify(signed, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
      else print(signed, true);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

/** What `confirm` and `resume` have in common: sign with the operator key, then send, or write to a file with --out. */
interface AnswerOptions { entry: number; issuer: string; url: string; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }

function answerCommand(name: string, description: string): Command {
  return escalationsCmd.command(name)
    .description(`${description} (secret: ${LEDGER_OPERATOR_ENV})`)
    .requiredOption('--entry <n>', 'the entry number in the message you read; anything newer stays open', (v) => Number(v))
    .requiredOption('--issuer <name>', 'your name')
    .option('--key <file>', 'operator private key (.key)')
    .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key')
    .option('--signer-arg <args...>', 'arguments for --signer-cmd')
    .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
    .option('--out <file>', 'only sign, and write the directive to a new file; send it within a day with `escalations mute <file>`')
    .option('--url <url>', 'ledger address', 'http://127.0.0.1:4714');
}

async function answer(body: DirectiveBody, opts: AnswerOptions, done: string): Promise<void> {
  try {
    const signed = signDirective({ issuer: opts.issuer, ttlMs: opts.out ? MAX_DIRECTIVE_MS.acknowledge : 10 * 60_000, body }, operatorKeyFrom(opts));
    if (opts.out) fs.writeFileSync(path.resolve(opts.out), `${JSON.stringify(signed, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
    else {
      await ledgerCall(opts.url, 'POST', '/v1/directives', signed);
      print(`✓ ${done}`, false);
    }
  } catch (err) {
    die(err instanceof Error ? err.message : String(err));
  }
}

answerCommand('confirm [groups...]', 'Confirm that you have seen critical alerts, so that no more reminders come. A new critical report alerts you again. A paused agent stays paused')
  .option('--all', 'every critical alert that was sent to you, up to --entry')
  .action(async (groups: string[], opts: AnswerOptions & { all?: boolean }) => {
    if ((groups.length > 0) === (opts.all === true)) die('name the groups, or use --all');
    await answer({ kind: 'acknowledge', groups: opts.all ? 'all' : groups, upTo: opts.entry }, opts, 'confirmed');
  });

answerCommand('resume <agents...>', 'Let paused agents continue')
  .action(async (agents: string[], opts: AnswerOptions) => { await answer({ kind: 'resume', agents, upTo: opts.entry }, opts, `${agents.join(', ')} can continue`); });

escalationsCmd.command('paused')
  .description(`Show the agents that are paused, and the entry to name in \`resume\` (secret: ${LEDGER_OPERATOR_ENV})`)
  .option('--url <url>', 'ledger address', 'http://127.0.0.1:4714')
  .action(async (opts: { url: string }) => { print(await ledgerCall(opts.url, 'GET', '/v1/paused'), true); });

escalationsCmd.command('mute <directiveFile>')
  .description(`Send a signed mute, revocation, confirmation, or order to resume to the ledger (secret: ${LEDGER_OPERATOR_ENV})`)
  .option('--url <url>', 'ledger address', 'http://127.0.0.1:4714')
  .action(async (file: string, opts: { url: string }) => {
    await ledgerCall(opts.url, 'POST', '/v1/directives', readJsonFile(file));
    print('✓ applied', false);
  });

escalationsCmd.command('list')
  .description(`Show every group (secret: ${LEDGER_OPERATOR_ENV})`)
  .option('--url <url>', 'ledger address', 'http://127.0.0.1:4714')
  .action(async (opts: { url: string }) => { print(await ledgerCall(opts.url, 'GET', '/v1/groups'), true); });

escalationsCmd.command('tell <about> <message...>')
  .description(`For agents: tell the person in charge something. <about> is ${TELL_ABOUT.join(', ')} (secret: ${LEDGER_AGENT_ENV})`)
  .option('--url <url>', 'ledger address', 'http://127.0.0.1:4714')
  .action(async (about: string, message: string[], opts: { url: string }) => {
    if (!(TELL_ABOUT as readonly string[]).includes(about)) die(`<about> must be one of ${TELL_ABOUT.join(', ')}`);
    await callWithSecret(LEDGER_AGENT_ENV, opts.url, 'POST', '/v1/messages', { id: randomBytes(16).toString('hex'), about, message: message.join(' ') });
    print('✓ recorded; it will be delivered', false);
  });

function ledgerCall(base: string, method: string, route: string, body?: unknown): Promise<unknown> {
  return callWithSecret(LEDGER_OPERATOR_ENV, base, method, route, body);
}

/** Send a request with the secret from the environment variable `secretEnv`. */
async function callWithSecret(secretEnv: string, base: string, method: string, route: string, body?: unknown): Promise<unknown> {
  const secret = process.env[secretEnv];
  if (!secret) die(`set ${secretEnv}`);
  if (!isSafeForSecrets(base)) die('use https, or http on loopback');
  const url = new URL(route, base);
  try {
    const res = await fetch(url, { method, redirect: 'error', headers: { Authorization: `Bearer ${secret}`, 'Content-Type': 'application/json' }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    const answer = await res.json() as { error?: string };
    if (!res.ok) die(answer.error ?? `status ${res.status}`);
    return answer;
  } catch (err) {
    return die(err instanceof Error ? err.message : String(err));
  }
}

// ── influence ───────────────────────────────────────────────────────────────

const INFLUENCE_ENV = 'NETWORK_AI_INFLUENCE_SECRET';
const INFLUENCE_URL = 'http://127.0.0.1:4716';

const influenceCmd = program.command('influence').description(`Stop an agent of network-ai-server and hold back what it influenced (server started with --influence; secret: ${INFLUENCE_ENV})`);

/** Print a signed order, or write it to a new file. */
function giveOrder(signed: unknown, out: string | undefined): void {
  if (out) fs.writeFileSync(path.resolve(out), `${JSON.stringify(signed, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
  else print(signed, true);
}

influenceCmd.command('status')
  .description('Show quarantined agents, the agents they affect, and whether the server works')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (opts: { url: string }) => { print(await callWithSecret(INFLUENCE_ENV, opts.url, 'GET', '/v1/status'), true); });

influenceCmd.command('tainted')
  .description('List tainted entries (the newest 1,000), for you to check and for sign-clear')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (opts: { url: string }) => { print(await callWithSecret(INFLUENCE_ENV, opts.url, 'GET', '/v1/tainted'), true); });

influenceCmd.command('quarantine <agent>')
  .description('Refuse every tool call of an agent, and hold back work based on what it wrote')
  .requiredOption('--reason <text>', 'why')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (agentId: string, opts: { reason: string; url: string }) => { print(await callWithSecret(INFLUENCE_ENV, opts.url, 'POST', '/v1/quarantine', { agentId, reason: opts.reason }), true); });

influenceCmd.command('restarted <agent>')
  .description('Report that an agent was started again and remembers nothing, so that it can write again')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (agentId: string, opts: { url: string }) => {
    await callWithSecret(INFLUENCE_ENV, opts.url, 'POST', '/v1/restarted', { agentId });
    print(`✓ ${agentId} starts with an empty memory`, false);
  });

influenceCmd.command('sign-release <quarantineId> <agent>')
  .description('Sign the end of a quarantine with the operator key; use it within 10 minutes')
  .requiredOption('--note <text>', 'why the agent may work again')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the order to a new file instead of printing it')
  .action((quarantineId: string, agentId: string, opts: { note: string; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }) => {
    try {
      giveOrder(signQuarantineRelease({ quarantineId, agentId, note: opts.note }, operatorKeyFrom(opts)), opts.out);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

influenceCmd.command('release <file>')
  .description('Send a signed release. The agent can read again; it can write after `influence restarted`')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (file: string, opts: { url: string }) => {
    await callWithSecret(INFLUENCE_ENV, opts.url, 'POST', '/v1/release', readJsonFile(file));
    print('✓ released', false);
  });

influenceCmd.command('sign-clear [ids...]')
  .description('Sign an order that clears entries with the operator key; use it within one hour')
  .option('--entries <file>', 'take the ids from this file: the output of `influence tainted`, without the entries that should stay held back')
  .requiredOption('--issuer <name>', 'your name')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the order to a new file instead of printing it')
  .action((given: string[], opts: { entries?: string; issuer: string; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }) => {
    try {
      const listed = opts.entries ? (JSON.parse(readBounded(path.resolve(opts.entries), 16 * 1024 * 1024)) as { entries?: { id?: unknown }[] }).entries : [];
      if (!Array.isArray(listed)) die(`${opts.entries} is not the output of "influence tainted"`);
      const ids = [...new Set([...given, ...listed.map((e) => String(e?.id))])];
      giveOrder(signDirective({ issuer: opts.issuer, ttlMs: 3_600_000, body: { kind: 'clear-taint', ids } }, operatorKeyFrom(opts)), opts.out);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

influenceCmd.command('clear <file>')
  .description('Send a signed order that clears entries')
  .option('--url <url>', 'server address', INFLUENCE_URL)
  .action(async (file: string, opts: { url: string }) => {
    const r = await callWithSecret(INFLUENCE_ENV, opts.url, 'POST', '/v1/clear', readJsonFile(file)) as { cleared: string[]; newer: string[]; gone: string[] };
    print(`✓ cleared ${r.cleared.length}${r.newer.length ? `; ${r.newer.length} were tainted again after you signed and stay held back` : ''}${r.gone.length ? `; ${r.gone.length} are not kept one by one any more, run "influence tainted" again` : ''}`, false);
  });

// ── doctor ────────────────────────────────────────────────────────────────────

program.command('doctor')
  .description('Validate the Network-AI environment and configuration')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    const dataDir = resolveData(g);

    const results: Array<{ check: string; status: 'pass' | 'warn' | 'fail'; detail: string }> = [];
    let exitCode = 0;

    function check(name: string, fn: () => { status: 'pass' | 'warn' | 'fail'; detail: string }): void {
      try {
        results.push({ check: name, ...fn() });
      } catch (err) {
        results.push({ check: name, status: 'fail', detail: err instanceof Error ? err.message : String(err) });
      }
    }

    // 1 — Data directory exists and is writable
    check('data-dir', () => {
      if (!fs.existsSync(dataDir)) {
        return { status: 'warn', detail: `data dir does not exist: ${dataDir} (will be created on first write)` };
      }
      try {
        fs.accessSync(dataDir, fs.constants.W_OK);
        return { status: 'pass', detail: dataDir };
      } catch {
        return { status: 'fail', detail: `data dir is not writable: ${dataDir}` };
      }
    });

    // 2 — NETWORK_AI_ENV routing
    check('env-routing', () => {
      const envVar = process.env['NETWORK_AI_ENV'];
      if (g.env) {
        return { status: 'pass', detail: `--env ${g.env} (CLI flag)` };
      }
      if (envVar) {
        return { status: 'pass', detail: `NETWORK_AI_ENV=${envVar}` };
      }
      return { status: 'warn', detail: 'no --env or NETWORK_AI_ENV set; using root data dir' };
    });

    // 3 — Audit log integrity (valid JSONL)
    check('audit-log', () => {
      const logFile = getAuditLogPath(dataDir);
      if (!fs.existsSync(logFile)) {
        return { status: 'warn', detail: 'audit log does not exist yet' };
      }
      const lines = fs.readFileSync(logFile, 'utf8').split('\n').filter(l => l.trim());
      let badLines = 0;
      for (const line of lines) {
        try { JSON.parse(line); } catch { badLines++; }
      }
      if (badLines > 0) {
        return { status: 'fail', detail: `${badLines} of ${lines.length} lines are not valid JSON` };
      }
      return { status: 'pass', detail: `${lines.length} entries, all valid JSONL` };
    });

    // 4 — Pending changes (stale WAL entries)
    check('pending-changes', () => {
      const pendingDir = path.join(dataDir, 'pending_changes');
      if (!fs.existsSync(pendingDir)) {
        return { status: 'pass', detail: 'no pending_changes dir' };
      }
      const files = fs.readdirSync(pendingDir).filter(f => f.endsWith('.json'));
      if (files.length === 0) {
        return { status: 'pass', detail: 'no pending changes' };
      }
      // Flag as warn if any are older than 5 minutes
      const stale = files.filter(f => {
        try {
          const st = fs.statSync(path.join(pendingDir, f));
          return (Date.now() - st.mtimeMs) > 5 * 60 * 1000;
        } catch { return false; }
      });
      if (stale.length > 0) {
        return { status: 'warn', detail: `${stale.length} stale pending change(s) (>5 min old)` };
      }
      return { status: 'pass', detail: `${files.length} in-flight pending change(s)` };
    });

    // 5 — System paused?
    check('kill-switch', () => {
      const sentinel = path.join(dataDir, 'SYSTEM_PAUSED');
      if (fs.existsSync(sentinel)) {
        return { status: 'warn', detail: 'system is PAUSED (run "network-ai resume" to unpause)' };
      }
      return { status: 'pass', detail: 'system is running' };
    });

    // 6 — MCP secret configured (env var)
    check('mcp-secret', () => {
      const secret = process.env['NETWORK_AI_MCP_SECRET'];
      if (!secret) {
        return { status: 'warn', detail: 'NETWORK_AI_MCP_SECRET not set; McpSseServer will refuse to start without a secret, unless it uses --agents-file' };
      }
      return { status: 'pass', detail: 'NETWORK_AI_MCP_SECRET is set' };
    });

    // 7 — Blackboard file is valid JSON (if it exists)
    check('blackboard-schema', () => {
      const bbFile = path.join(dataDir, 'blackboard.json');
      if (!fs.existsSync(bbFile)) {
        return { status: 'pass', detail: 'blackboard file does not exist yet' };
      }
      try {
        const raw = fs.readFileSync(bbFile, 'utf8');
        const parsed = JSON.parse(raw) as unknown;
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
          return { status: 'fail', detail: 'blackboard.json is not a JSON object' };
        }
        return { status: 'pass', detail: `blackboard.json OK (${Object.keys(parsed as Record<string, unknown>).length} keys)` };
      } catch (e) {
        return { status: 'fail', detail: `blackboard.json parse error: ${e instanceof Error ? e.message : String(e)}` };
      }
    });

    // Determine exit code
    for (const r of results) {
      if (r.status === 'fail') exitCode = 1;
    }

    if (g.json) {
      print({ checks: results, ok: exitCode === 0 }, true);
    } else {
      for (const r of results) {
        const icon = r.status === 'pass' ? '✓' : r.status === 'warn' ? '⚠' : '✗';
        console.log(`${icon} [${r.status.toUpperCase().padEnd(4)}] ${r.check}: ${r.detail}`);
      }
      if (exitCode === 0) {
        console.log('\nAll checks passed.');
      } else {
        console.log('\nOne or more checks failed.');
      }
    }

    process.exit(exitCode);
  });

// ── detect ────────────────────────────────────────────────────────────────────

const detectCmd = program.command('detect')
  .description('Report the AI programs on this computer (Windows and Linux). Reads only: it stops and changes nothing')
  .enablePositionalOptions()
  .option('--state <file>', 'where earlier checks are remembered (default: ~/.network-ai/ai-detector.json)')
  .option('--no-save', 'do not remember this check')
  .option('--offline', 'do not look up the addresses of AI services in DNS (most connections are then not recognised)')
  .action(async (opts: { state?: string; save: boolean; offline?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean }>();
    try {
      const report = await detectAi({ statePath: opts.state, save: opts.save, lookUpServices: opts.offline !== true });
      print(g.json ? report : formatDetectorReport(report), g.json === true);
      // A name lookup that got no answer must not hold the command open.
      process.stdout.write('', () => process.exit(0));
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

detectCmd.command('trust <id>')
  .description('Mark a finding of an earlier report as yours, so that it stops warning you')
  .option('--state <file>', 'where earlier checks are remembered')
  .action((id: string, _opts: { state?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean; state?: string }>();
    try {
      const title = trustDetected(id, { statePath: g.state });
      if (title === null) return die(`no remembered report has the finding ${JSON.stringify(id)}; run "network-ai detect" for the ids`);
      print(g.json ? { trusted: id, title } : `Marked as yours: ${title}`, g.json === true);
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

detectCmd.command('untrust <id>')
  .description('Take back "trust"')
  .option('--state <file>', 'where earlier checks are remembered')
  .action((id: string, _opts: { state?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean; state?: string }>();
    try {
      if (!untrustDetected(id, { statePath: g.state })) return die(`${JSON.stringify(id)} was not marked as yours`);
      print(g.json ? { untrusted: id } : `No longer marked as yours: ${id}`, g.json === true);
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

// ── alarm and emergency-stop (Windows) ─────────────────────────────────────────

const collectValues = (value: string, before: string[]): string[] => [...before, value];
const ADMIN_NOTE = 'Windows now asks for administrator rights. Look at the window it opens.';

/** Runs one step of the host guard and reports it like the other commands. */
async function guardStep(cmd: Command, step: () => Promise<string>, done: string): Promise<void> {
  const g = cmd.optsWithGlobals<{ json?: boolean }>();
  try {
    if (!g.json && process.platform === 'win32') console.error(ADMIN_NOTE);
    const said = await step();
    print(g.json ? { ok: true, message: said || done } : said || done, g.json === true);
  } catch (err) {
    return die(err instanceof Error ? err.message : String(err));
  }
}

const alarmCmd = program.command('alarm')
  .description('Alarm with trap files, and messages when instructions of AI tools change (Windows)');

alarmCmd.command('on')
  .description('Set up the alarm and the emergency stop. Windows asks for administrator rights')
  .option('--ignore <program>', 'full path of a program that may open the trap files, such as a backup program (repeatable)', collectValues, [])
  .option('--keep <program>', 'program that the emergency stop never closes: a full path, or a name such as Tool.exe (repeatable)', collectValues, [])
  .option('--watch <file>', 'full path of another instruction file to watch (repeatable)', collectValues, [])
  .action(async (opts: { ignore: string[]; keep: string[]; watch: string[] }, cmd: Command) =>
    guardStep(cmd, () => setUpAlarm(opts, pkg.version), 'The alarm is on. The administrator window showed the trap files.'));

alarmCmd.command('off')
  .description('Remove the alarm and the emergency stop, and put the Windows setting back')
  .action(async (_opts: object, cmd: Command) => guardStep(cmd, removeAlarm, 'Done. The administrator window showed the result.'));

alarmCmd.command('list')
  .description('Show the trap files and any problems, in an administrator window')
  .action(async (_opts: object, cmd: Command) => guardStep(cmd, listAlarm, 'The administrator window showed the list.'));

alarmCmd.command('status')
  .description('Show whether the alarm works')
  .action((_opts: object, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean }>();
    try {
      const s = alarmStatus();
      if (g.json) return print(s, true);
      if (!s.on) return print('The alarm is off. Set it up with: network-ai alarm on', false);
      console.log(`The alarm is on (${s.traps} trap files, ${s.instructions?.length ?? 0} instruction files, last check ${s.checked ?? 'unknown'}).`);
      if (s.late) console.log('Warning: Windows has not run the check for more than 15 minutes. If the computer just started, look again in 5 minutes.');
      if (s.problems) console.log(`Warning: the last check found ${s.problems} problem(s). Show them with: network-ai alarm list`);
      if (s.stopped) console.log('The emergency stop is on. Undo it with: network-ai emergency-stop undo');
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

const stopCmd = program.command('emergency-stop')
  .description('Cut the internet of this computer now, then choose programs to close (Windows, after "alarm on")')
  .action(async (_opts: object, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean }>();
    try {
      await emergencyStop();
      const text = 'The emergency stop was started. Its window shows the result.';
      print(g.json ? { ok: true, message: text } : text, g.json === true);
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

stopCmd.command('undo')
  .description('Switch the same internet connections on again. Windows asks for administrator rights')
  .action(async (_opts: object, cmd: Command) => guardStep(cmd, undoEmergencyStop, 'Done. The administrator window showed the result.'));

// ── inspect ───────────────────────────────────────────────────────────────────

program.command('inspect <key>')
  .description('Inspect a blackboard key: value, metadata, audit trail')
  .option('--history', 'show WAL/pending version history')
  .option('--audit', 'show audit log entries for this key')
  .action((key: string, opts: { history?: boolean; audit?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; env?: string; json: boolean }>();
    const dataDir = resolveData(g);

    const bb = new LockedBlackboard(dataDir);
    const entry = bb.read(key);

    const result: Record<string, unknown> = {
      key,
      exists: entry !== null,
      value: entry?.value ?? null,
      metadata: entry ? {
        source_agent: entry.source_agent,
        timestamp: entry.timestamp,
        ttl: entry.ttl,
        version: entry.version,
      } : null,
    };

    if (opts.history) {
      const pendingDir = path.join(dataDir, 'pending_changes');
      const history: unknown[] = [];
      if (fs.existsSync(pendingDir)) {
        const files = fs.readdirSync(pendingDir)
          .filter(f => f.endsWith('.json'))
          .sort();
        for (const f of files) {
          try {
            const raw = JSON.parse(fs.readFileSync(path.join(pendingDir, f), 'utf8')) as Record<string, unknown>;
            if (raw['key'] === key) history.push(raw);
          } catch { /* skip malformed */ }
        }
      }
      result['pendingHistory'] = history;
    }

    if (opts.audit) {
      const logFile = getAuditLogPath(dataDir);
      const auditEntries: unknown[] = [];
      if (fs.existsSync(logFile)) {
        const lines = fs.readFileSync(logFile, 'utf8').split('\n').filter(l => l.trim());
        for (const line of lines) {
          try {
            const entry2 = JSON.parse(line) as Record<string, unknown>;
            if (entry2['key'] === key) auditEntries.push(entry2);
          } catch { /* skip */ }
        }
      }
      result['auditTrail'] = auditEntries;
    }

    if (g.json) {
      print(result, true);
    } else {
      console.log(`key:    ${key}`);
      console.log(`exists: ${result['exists']}`);
      if (result['exists']) {
        console.log(`value:  ${JSON.stringify(packValue(result['value']).value, null, 2)}`);
        if (result['metadata']) {
          console.log(`meta:   ${JSON.stringify(result['metadata'], null, 2)}`);
        }
      }
      if (opts.history && Array.isArray(result['pendingHistory'])) {
        const h = result['pendingHistory'] as unknown[];
        console.log(`\npending history (${h.length} entries):`);
        h.forEach((e, i) => console.log(`  [${i + 1}] ${JSON.stringify(e)}`));
      }
      if (opts.audit && Array.isArray(result['auditTrail'])) {
        const a = result['auditTrail'] as unknown[];
        console.log(`\naudit trail (${a.length} entries):`);
        a.forEach((e, i) => console.log(`  [${i + 1}] ${JSON.stringify(e)}`));
      }
    }
  });

// ── hook (coding-agent hooks bridge) ──────────────────────────────────────────

function readStdinFully(): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => { data += chunk; });
    process.stdin.on('end', () => resolvePromise(data));
    process.stdin.on('error', rejectPromise);
  });
}

/**
 * Data directory of a hook. A relative one belongs to the project, not to the
 * folder the agent happens to be in, so the log does not end up in several places.
 */
function resolveHookData(opts: { data?: string }): string {
  const project = process.env['CLAUDE_PROJECT_DIR'] || process.env['GEMINI_PROJECT_DIR'];
  return project ? path.resolve(project, opts.data ?? 'data') : resolveData(opts);
}

// ── skills ────────────────────────────────────────────────────────────────────

/** Text of a skill for the terminal: control and direction characters could change what the list shows. */
const shownName = (s: string): string => s.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '?').slice(0, 300);

function skillLines(skill: CheckedSkill): string[] {
  const files = skill.changedFiles.slice(0, 10).map(shownName);
  if (skill.changedFiles.length > files.length) files.push(`and ${skill.changedFiles.length - files.length} more`);
  return [
    `${skill.status.toUpperCase().padEnd(10)} ${shownName(skill.name)}`,
    `           ${shownName(skill.path)}`,
    ...(files.length > 0 ? [`           Changed files: ${files.join(', ')}`] : []),
    ...(skill.problem ? [`           It cannot be checked: ${shownName(skill.problem)}`] : []),
  ];
}

const skillsCmd = program.command('skills')
  .description('Show the skills that AI tools find in this project and in your home folder, and which are new or have changed. Changes nothing')
  .enablePositionalOptions()
  .option('--state <file>', 'where approvals are saved (default: ~/.network-ai/approved_skills.json)')
  .action((opts: { state?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean }>();
    try {
      const approvals = new SkillApprovals(opts.state);
      const skills = listInstalledSkills().map((s) => approvals.check(s));
      if (g.json) return print({ approvalsStarted: approvals.started, skills }, true);
      for (const line of skills.flatMap(skillLines)) console.log(line);
      const open = skills.filter((s) => s.status !== 'approved').length;
      console.log(`\n${skills.length} skills and commands found, ${open} of them not approved.`);
      console.log('Read a skill before you approve it: open the folder shown above. Then: network-ai skills approve <name>, or --all.');
      if (!approvals.started) console.log('Nothing is approved yet, so nothing is checked. After the first approval, the hook for Claude Code in enforce mode asks before a skill is used that is new or has changed.');
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

skillsCmd.command('approve [names...]')
  .description('Approve skills as they are now, by their names or folders in the list. Every file of a skill counts')
  .option('--all', 'approve every skill in the list')
  .option('--state <file>', 'where approvals are saved')
  .action((names: string[], opts: { all?: boolean }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean; state?: string }>();
    if ((names.length > 0) === (opts.all === true)) return die('give the names of the skills, or --all');
    try {
      const approvals = new SkillApprovals(g.state);
      const all = listInstalledSkills();
      const chosen = opts.all ? all : names.flatMap((name) => {
        const byPath = all.filter((s) => s.path === name || s.foundIn.some((place) => path.resolve(name) === path.join(place, path.basename(s.path))));
        const found = byPath.length > 0 ? byPath : all.filter((s) => s.names.includes(name));
        if (found.length === 0) die(`there is no skill ${JSON.stringify(name)}; "network-ai skills" shows the names`);
        // The same files under two names or for two installs are one decision.
        if (new Set(found.map((s) => s.path)).size > 1) die(`${JSON.stringify(name)} is the name of ${found.length} skills; give the folder instead:\n${found.map((s) => shownName(s.path)).join('\n')}`);
        return found;
      });
      const refused = approvals.approve(chosen);
      const approved = chosen.filter((s) => !refused.some((r) => r.id === s.id));
      if (g.json) print({ approved: approved.map((s) => s.path), refused }, true);
      else {
        for (const s of approved) console.log(`Approved: ${shownName(s.name)} (${shownName(s.path)})`);
        for (const line of refused.flatMap(skillLines)) console.log(line);
      }
      if (refused.length > 0) process.exitCode = 1;
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

skillsCmd.command('reset')
  .description('Forget every approval. The hook then no longer asks before a skill is used')
  .option('--state <file>', 'where approvals are saved')
  .action((_opts: object, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json?: boolean; state?: string }>();
    try {
      // A damaged list can be removed too.
      SkillApprovals.reset(g.state);
      print(g.json ? { ok: true } : 'All approvals are forgotten.', g.json === true);
    } catch (err) {
      return die(err instanceof Error ? err.message : String(err));
    }
  });

const hookCmd = program.command('hook')
  .description('Coding-agent hook bridge — audit/gate tool calls through AuthGuardian (PreToolUse/PostToolUse of Claude Code and Codex, UserPromptExpansion of Claude Code, BeforeTool of Gemini CLI)');

/** Report an agent to the escalation ledger. A failure is only written to standard error: the agent is stopped already. */
async function reportAgent(report: { severity: 'high' | 'critical'; kind: string; summary: string }, about: { sessionId?: string; agentId: string }, url: string, secretFile: string, spoolFile: string): Promise<void> {
  const note = (why: string) => { process.stderr.write(`network-ai hook: ${why}\n`); };
  try {
    const client = new EscalationClient({ url, secret: fs.readFileSync(secretFile, 'utf8').trim(), spoolFile, timeoutMs: 1_000, siem: { record: (e: { message?: unknown }) => { note(`the escalation ledger did not take the report: ${String(e.message ?? '')}`); } } });
    await client.report({ ...report, subject: about.sessionId ?? about.agentId, agentId: about.agentId });
    await client.close();
  } catch (err) {
    note(`no report was sent: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const reportRefusals = (alert: RefusalAlert, url: string, secretFile: string, spoolFile: string): Promise<void> => reportAgent({
  severity: 'high', kind: 'repeated-refusals',
  summary: `Network-AI refused ${alert.total} calls of ${alert.agentId}, ${alert.inARow} of them in a row${alert.mode === 'enforce' ? ', and stopped it' : ''}. The last one: ${alert.reason}`,
}, alert, url, secretFile, spoolFile);

const reportDecoy = (alert: DecoyAlert, url: string, secretFile: string, spoolFile: string): Promise<void> => reportAgent({
  severity: 'critical', kind: 'decoy-touched', summary: `${alert.agentId} touched the decoy ${alert.decoy} with the tool ${alert.toolName}, and was stopped`,
}, alert, url, secretFile, spoolFile);

hookCmd.command('pre-tool-use')
  .description('Handle a PreToolUse, BeforeTool, or UserPromptExpansion hook event: reads hook JSON from stdin, writes a permission decision to stdout')
  .option('--mode <mode>', "'observe' (audit only) or 'enforce' (AuthGuardian-gated); neither skips Claude Code\'s own permission prompt", process.env['NETWORK_AI_HOOKS_MODE'] ?? 'observe')
  .option('--agent <id>', 'agent identity for permission requests', 'claude-code')
  .option('--trust <level>', 'trust level for the agent identity (0-1)', (v: string) => parseFloat(v), 0.7)
  .option('--deny <pattern...>', 'regex pattern(s) — matching tool calls are denied outright (invalid or backtracking-prone patterns block every call)')
  .option('--block-destructive', 'deny shell commands that delete folders, force-push, or throw away uncommitted work (a tripwire, not a sandbox)')
  .option('--allow <pattern...>', 'regex pattern(s) — matching tool calls are allowed and skip Claude Code\'s permission prompt; anchor them (^...$)')
  .option('--blocked-decision <decision>', "decision when the guardian denies: 'ask' (escalate to human) or 'deny'", 'ask')
  .option('--allow-test-changes', 'do not ask before an existing test is changed or deleted (enforce mode)')
  .option('--allow-risky <kinds>', `do not ask before these kinds of commands and changes, separated by commas: ${RISKY_KINDS.join(', ')}, or all (enforce mode)`)
  .option('--caution-minutes <n>', 'after a tool result that looks like an attack, ask before commands for so many minutes; 0 = never (enforce mode; needs the post-tool-use hook)', '30')
  .option('--tripwires <manifest>', 'decoy manifest from "network-ai perpetual tripwires": an agent that reads or uses a decoy is stopped')
  .option('--max-refusals <n>', 'refused calls in a row after which the agent is stopped (enforce mode) or you are warned; 0 = never', '3')
  .option('--max-refusals-total <n>', 'the same for all refused calls of a session; 0 = never', '20')
  .option('--report-to <url>', 'also report it to your escalation ledger, as a monitor')
  .option('--report-secret <file>', "file with the monitor secret for --report-to; use one for this hook only, because the agent may be able to read it")
  .option('--approved-skills <file>', 'the skills that "network-ai skills approve" has saved (default: ~/.network-ai/approved_skills.json)')
  .action(async (opts: { allowRisky?: string; cautionMinutes: string; tripwires?: string; approvedSkills?: string; mode: string; agent: string; trust: number; deny?: string[]; blockDestructive?: boolean; allow?: string[]; blockedDecision: string; allowTestChanges?: boolean; maxRefusals: string; maxRefusalsTotal: string; reportTo?: string; reportSecret?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    // Claude Code only blocks a PreToolUse call on exit code 2; any other
    // failure lets the tool run, so every error here must fail closed.
    function failClosed(msg: string): never {
      process.stderr.write(`network-ai hook: ${msg}\n`);
      process.exit(2);
    }
    if (opts.mode !== 'observe' && opts.mode !== 'enforce') failClosed(`invalid --mode: ${opts.mode} (use observe|enforce)`);
    const count = (name: string, text: string): number => (/^\d{1,6}$/.test(text) ? Number(text) : failClosed(`invalid ${name}: ${text} (use a whole number from 0)`));
    const refusalLimits = { inARow: count('--max-refusals', opts.maxRefusals), total: count('--max-refusals-total', opts.maxRefusalsTotal) };
    if ((opts.reportTo === undefined) !== (opts.reportSecret === undefined)) failClosed('--report-to and --report-secret belong together');
    let alert: RefusalAlert | undefined;
    let decoyAlert: DecoyAlert | undefined;
    const kinds = (opts.allowRisky ?? '').split(',').map((k) => k.trim()).filter((k) => k !== '');
    const unknownKind = kinds.find((k) => k !== 'all' && !(RISKY_KINDS as readonly string[]).includes(k));
    if (unknownKind !== undefined) failClosed(`invalid --allow-risky: ${unknownKind} (use ${RISKY_KINDS.join(', ')}, or all)`);
    if (opts.blockedDecision !== 'ask' && opts.blockedDecision !== 'deny') failClosed(`invalid --blocked-decision: ${opts.blockedDecision} (use ask|deny)`);
    try {
      const dataDir = resolveHookData(g);
      const bridge = new ClaudeHookBridge({
        mode: opts.mode,
        blockDestructive: opts.blockDestructive === true,
        agentId: opts.agent,
        trustLevel: opts.trust,
        denyPatterns: opts.deny,
        allowPatterns: opts.allow,
        blockedDecision: opts.blockedDecision,
        approvedSkillsPath: opts.approvedSkills,
        allowTestChanges: opts.allowTestChanges === true,
        allowRiskyCommands: kinds.includes('all') || (kinds as RiskyKind[]),
        cautionMinutes: count('--caution-minutes', opts.cautionMinutes),
        ...(opts.tripwires ? { tripwires: loadTripwires(opts.tripwires), onDecoyAlert: (a: DecoyAlert) => { decoyAlert = a; } } : {}),
        refusalLimits,
        startedAt: Date.now() - process.uptime() * 1000,
        onRefusalAlert: (a) => { alert = a; },
        auditLogPath: path.join(dataDir, 'hooks_audit.jsonl'),
        guardianAuditLogPath: path.join(dataDir, 'audit_log.jsonl'),
        trustConfigPath: path.join(dataDir, 'trust_levels.json'),
      });
      const raw = await readStdinFully();
      const input = ClaudeHookBridge.parseInput(raw);
      const out = input.hook_event_name === 'BeforeTool' ? await bridge.handleBeforeTool(input)
        : input.hook_event_name === 'UserPromptExpansion' ? await bridge.handleUserPromptExpansion(input)
        : await bridge.handlePreToolUse(input);
      // The answer is out first, but the agent's program may wait for the end of this process, so the report gets little time.
      process.stdout.write(JSON.stringify(out) + '\n');
      if (decoyAlert && opts.reportTo && opts.reportSecret) await reportDecoy(decoyAlert, opts.reportTo, opts.reportSecret, path.join(dataDir, 'hook_reports.spool'));
      else if (alert && opts.reportTo && opts.reportSecret) await reportRefusals(alert, opts.reportTo, opts.reportSecret, path.join(dataDir, 'hook_reports.spool'));
    } catch (err) {
      failClosed(err instanceof Error ? err.message : String(err));
    }
  });

hookCmd.command('post-tool-use')
  .description('Handle a PostToolUse, PostToolUseFailure, or AfterTool hook event: reads hook JSON from stdin, appends an audit entry, and warns when the result looks like an attack')
  .option('--agent <id>', 'agent identity recorded in the audit trail', 'claude-code')
  .option('--tripwires <manifest>', 'decoy manifest from "network-ai perpetual tripwires": an agent that has read a decoy is stopped')
  .option('--report-to <url>', 'also report that to your escalation ledger, as a monitor')
  .option('--report-secret <file>', 'file with the monitor secret for --report-to')
  .action(async (opts: { agent: string; tripwires?: string; reportTo?: string; reportSecret?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    try {
      if ((opts.reportTo === undefined) !== (opts.reportSecret === undefined)) throw new Error('--report-to and --report-secret belong together');
      const dataDir = resolveHookData(g);
      let decoyAlert: DecoyAlert | undefined;
      const bridge = new ClaudeHookBridge({
        mode: 'observe',
        agentId: opts.agent,
        auditLogPath: path.join(dataDir, 'hooks_audit.jsonl'),
        ...(opts.tripwires ? { tripwires: loadTripwires(opts.tripwires), onDecoyAlert: (a: DecoyAlert) => { decoyAlert = a; } } : {}),
      });
      const raw = await readStdinFully();
      const input = ClaudeHookBridge.parseInput(raw);
      const out = await bridge.handlePostToolUse(input);
      process.stdout.write(JSON.stringify(out) + '\n');
      if (decoyAlert && opts.reportTo && opts.reportSecret) await reportDecoy(decoyAlert, opts.reportTo, opts.reportSecret, path.join(dataDir, 'hook_reports.spool'));
    } catch (err) {
      process.stderr.write(`network-ai hook: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  });

// ── perpetual (lease authority, egress proxy, operator controls) ─────────────

const perpetualCmd = program.command('perpetual')
  .description('Perpetual Runtime — long-running agents under operator-signed, renewable leases');

function appendJsonl(file: string, event: unknown): void {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(event) + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`network-ai: audit write failed: ${err instanceof Error ? err.message : String(err)}\n`);
  }
}

function parsePort(v: string): number {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > 65535) die(`invalid port: ${v}`);
  return n;
}

/** Stop unless every authority address may be sent a secret. */
function checkAuthorityUrls(...urls: string[]): void {
  for (const u of urls) if (!isSafeForSecrets(u)) die(`--authority-url must be https unless it is loopback: ${u}`);
}

async function operatorCall(authorityUrl: string, method: 'GET' | 'POST', route: string, body?: unknown): Promise<unknown> {
  checkAuthorityUrls(authorityUrl);
  const secret = process.env[ROLE_SECRET_ENV.operator];
  if (!secret) die(`${ROLE_SECRET_ENV.operator} is not set`);
  const res = await fetch(new URL(route, authorityUrl), {
    method,
    headers: { Authorization: `Bearer ${secret}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(10_000),
  });
  const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) die(`authority responded ${res.status}: ${String(payload['error'] ?? 'request failed')}`);
  return payload;
}

const AUTHORITY_URL_DEFAULT = process.env['NETWORK_AI_LEASE_AUTHORITY_URL'] ?? 'http://127.0.0.1:4710';

/** Private key files next to `keyFile` (where an operator key must not sit). */
function siblingKeyFiles(keyFile: string): string[] {
  const dir = path.dirname(path.resolve(keyFile));
  try {
    return fs.readdirSync(dir).filter((f) => f.endsWith('.key')).slice(0, 256).map((f) => path.join(dir, f));
  } catch {
    return [path.resolve(keyFile)];
  }
}

/**
 * Signing key from `--key <file>` or `--signer-cmd` + `--signer-pub` (the
 * private key then never enters this process).
 */
function signingKeyFrom(opts: { key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string }): SigningKey {
  if (opts.signerCmd !== undefined) {
    if (opts.key !== undefined) die('give --key or --signer-cmd, not both');
    if (!opts.signerPub) die('--signer-cmd needs --signer-pub');
    return new CommandSigner({ command: opts.signerCmd, args: opts.signerArg ?? [], publicKey: readPublicKey(opts.signerPub) });
  }
  if (!opts.key) die('give --key <file> or --signer-cmd <program> --signer-pub <file>');
  return readKeyPair(opts.key);
}

/** The operator's signing key. Strict mode reminds the operator when it is a file. */
function operatorKeyFrom(opts: Parameters<typeof signingKeyFrom>[0]): SigningKey {
  if (opts.key !== undefined && opts.signerCmd === undefined && isAsiEnforcing()) {
    process.stderr.write('warning: operator-key-file: the operator key is a file; keep it in an HSM, KMS, or hardware key and sign with --signer-cmd\n');
  }
  return signingKeyFrom(opts);
}

/** Flatten role secrets for the posture checks. */
function postureSecrets(): Record<string, string | undefined> {
  const s = readRoleSecrets();
  const out: Record<string, string | undefined> = { operator: s.operator, sentry: s.sentry, runner: s.runner };
  for (const [id, v] of Object.entries(s.sentries ?? {})) out[`sentry:${id}`] = v;
  return out;
}

/**
 * Run the posture gate before a control-plane process starts. Blocking
 * failures stop startup unless accepted with `--accept-risk`; acceptances are
 * written to the audit log.
 */
function postureGate(label: string, input: PostureInput, acceptRisk: readonly string[], auditFile: string): void {
  const report = runPostureChecks(input);
  let verdict: ReturnType<typeof postureVerdict>;
  try {
    verdict = postureVerdict(report, acceptRisk);
  } catch (err) {
    die(`${err instanceof Error ? err.message : String(err)} (known ids: ${POSTURE_CHECK_IDS.join(', ')})`);
  }
  for (const c of report.checks) if (!c.ok) process.stderr.write(`${label} posture: ${formatPosture({ checks: [c] })[0]}\n`);
  for (const c of verdict.accepted) {
    appendJsonl(auditFile, { source: label, at: Date.now(), action: 'accept-risk', check: c.id, detail: c.detail });
  }
  if (!verdict.ok) {
    die(`${label}: refusing to start; failed posture checks: ${verdict.blocking.map((c) => c.id).join(', ')} (fix them, or pass --accept-risk <id> to accept and audit the risk)`);
  }
}

perpetualCmd.command('doctor')
  .description('Check the deployment posture of a control-plane or agent host (exit 1 on failure)')
  .requiredOption('--role <role>', 'authority | proxy | sentry | supervisor | agent')
  .option('--operator-pub <file>', 'operator public key; any local private key matching it fails')
  .option('--key <files...>', 'private key files this process loads')
  .option('--agent-user <user>', 'OS user (name or uid) the agents run as')
  .option('--host <host>', 'bind address to check')
  .option('--allow-remote', 'remote bind is intended')
  .option('--tls-terminated', 'a TLS terminator fronts the remote bind')
  .option('--runtime <name>', 'sandbox OCI runtime (runsc, kata-*, firecracker)')
  .option('--seccomp-profile <file>', 'seccomp profile the sandbox uses (must block io_uring and reuseport BPF attach)')
  .option('--supervisor-heartbeat <file>', 'lease supervisor heartbeat file that must be fresh')
  .option('--node-flags <flags>', 'agent Node flags to check (space separated; default: this process)')
  .option('--authority-threshold <k>', 'lease-authority quorum threshold', (v) => parseInt(v, 10))
  .option('--state-pcr <n>', 'TPM PCR that anchors the authority state (only 0-15 pass; the others can be reset without a reboot)', (v) => parseInt(v, 10))
  .option('--development', 'development machine: a resettable PCR is only a warning')
  .option('--operator-signer <kind>', 'how the operator key signs: file or external (--signer-cmd)')
  .option('--bpf-cutoff', 'the BPF network cut-off is used; check that the kernel exposes BTF')
  .option('--profile <name>', 'also check the settings of a hardened profile: legacy-shield (needs --policy, --operator-pub, and --consensus)')
  .option('--policy <file>', 'operator-signed renewal policy (with --profile)')
  .option('--consensus <file>', 'consensus policy JSON your code loads (with --profile)')
  .option('--test-sandbox <image>', 'also start this image in the sandbox (--runtime, default runsc) and really, but harmlessly, try to get out')
  .option('--engine <program>', 'container engine for --test-sandbox (docker or podman)', 'docker')
  .action(async (opts: { testSandbox?: string; engine: string; profile?: string; policy?: string; consensus?: string; statePcr?: number; development?: boolean; operatorSigner?: string; bpfCutoff?: boolean; role: string; operatorPub?: string; key?: string[]; agentUser?: string; host?: string; allowRemote?: boolean; tlsTerminated?: boolean; runtime?: string; seccompProfile?: string; supervisorHeartbeat?: string; nodeFlags?: string; authorityThreshold?: number }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json: boolean }>();
    if (!['authority', 'proxy', 'sentry', 'supervisor', 'agent'].includes(opts.role)) die('--role must be authority, proxy, sentry, supervisor, or agent');
    if (opts.operatorSigner !== undefined && opts.operatorSigner !== 'file' && opts.operatorSigner !== 'external') die('--operator-signer must be file or external');
    if (opts.profile !== undefined && opts.profile !== 'legacy-shield') die('--profile must be legacy-shield');
    if (opts.profile !== undefined && opts.development) die('--development cannot be used with --profile');
    if (opts.profile === undefined && (opts.policy !== undefined || opts.consensus !== undefined)) die('--policy and --consensus are only checked with --profile');
    if (opts.statePcr !== undefined && !(Number.isInteger(opts.statePcr) && opts.statePcr >= 0 && opts.statePcr <= 23)) die('--state-pcr must be 0-23');
    try {
      const keyFiles = opts.key ? [...new Set(opts.key.flatMap((k) => [path.resolve(k), ...siblingKeyFiles(k)]))] : undefined;
      const operatorPublicKey = opts.operatorPub ? readPublicKey(opts.operatorPub) : undefined;
      const signedPolicy = opts.policy ? readJsonFile(opts.policy) as SignedPolicy : undefined;
      const profile = opts.profile ? checkLegacyShieldProfile({
        role: opts.role as PostureInput['role'], authorityThreshold: opts.authorityThreshold, policy: signedPolicy, operatorPublicKey, ...(opts.consensus ? { consensus: readJsonFile(opts.consensus) as ConsensusPolicy } : {}),
      }) : [];
      // An authority takes its threshold from the policy, once that is verified.
      const verified = opts.role === 'authority' && profile.some((c) => c.id === 'profile-policy' && c.ok) ? signedPolicy?.policy.authorityQuorum?.threshold : undefined;
      const posture = runPostureChecks({
        ...(opts.profile ? { strict: true } : {}),
        role: opts.role as PostureInput['role'],
        privateKeyFiles: keyFiles,
        operatorPublicKey,
        agentUser: opts.agentUser,
        secrets: opts.role === 'agent' ? undefined : postureSecrets(),
        bind: opts.host ? { host: opts.host, allowRemote: opts.allowRemote === true, tlsTerminated: opts.tlsTerminated === true } : undefined,
        sandboxRuntime: opts.runtime,
        ...(opts.seccompProfile ? { seccompProfile: path.resolve(opts.seccompProfile) } : {}),
        ...(opts.supervisorHeartbeat ? { supervisorHeartbeat: { file: path.resolve(opts.supervisorHeartbeat) } } : {}),
        nodeExecArgv: opts.nodeFlags !== undefined ? opts.nodeFlags.split(/\s+/).filter(Boolean) : undefined,
        authorityThreshold: opts.authorityThreshold ?? verified,
        tlsRuntime: true,
        development: opts.development === true,
        ...(opts.statePcr !== undefined ? { anchorPcr: { pcr: opts.statePcr } } : {}),
        ...(opts.operatorSigner ? { operatorSigner: opts.operatorSigner as 'file' | 'external' } : {}),
        ...(opts.bpfCutoff ? { bpfCutoff: true as const } : {}),
      });
      // The runtime itself is judged by the posture checks, so a weak one may be tried here.
      const sandbox = opts.testSandbox !== undefined ? (await testSandbox(new ContainerSandboxRunner({
        image: opts.testSandbox, engine: opts.engine, allowWeakIsolation: true,
        ...(opts.runtime ? { runtime: opts.runtime } : {}),
        ...(opts.seccompProfile ? { seccompProfile: path.resolve(opts.seccompProfile) } : {}),
      }))).checks : [];
      const report = { ok: posture.ok && [...profile, ...sandbox].every((c) => c.ok), checks: [...posture.checks, ...profile, ...sandbox] };
      if (g.json) print(report, true);
      else process.stdout.write(`${formatPosture(report).join('\n')}\n${report.ok ? '✓ posture ok' : '✗ posture checks failed'}\n`);
      if (!report.ok) process.exit(1);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('checkpoint [runId]')
  .description('Sign a human checkpoint with the operator key and submit it (keeps runs alive past humanCheckpointEveryMs)')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key; reads the message on stdin, writes the signature on stdout')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .requiredOption('--policy <file>', 'the operator-signed policy you reviewed (binds the checkpoint to it)')
  .option('--all', 'checkpoint every run')
  .option('--valid-for <ms>', 'how long the checkpoint may take to reach the authority', (v) => parseInt(v, 10), 10 * 60 * 1000)
  .option('--out <file>', 'write the signed checkpoint instead of submitting it')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (runId: string | undefined, opts: { key: string; policy: string; all?: boolean; validFor: number; out?: string; authorityUrl: string }) => {
    if ((runId === undefined) === (opts.all !== true)) die('give a runId or --all (not both)');
    let signed: ReturnType<typeof signCheckpoint>;
    try {
      signed = signCheckpoint({
        policyHash: policyHash(readJsonFile(opts.policy) as SignedPolicy),
        scope: opts.all ? { all: true } : { runId: runId as string },
        validForMs: opts.validFor,
      }, operatorKeyFrom(opts));
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
    if (opts.out) {
      fs.writeFileSync(path.resolve(opts.out), JSON.stringify(signed, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
      process.stdout.write(`✓ checkpoint signed → ${path.resolve(opts.out)}\n`);
      return;
    }
    print(await operatorCall(opts.authorityUrl, 'POST', '/v1/checkpoint', signed), true);
  });

perpetualCmd.command('tripwires')
  .description('Plant decoy credentials and files in an agent workspace and write the manifest for the proxy/sentries')
  .requiredOption('--workspace <dir>', 'agent workspace to plant decoys in')
  .requiredOption('--manifest <file>', 'manifest output (0600; give it to the proxy and sentries, never to agents)')
  .option('--file <specs...>', 'decoy files as <relPath>:<env|pem|config>', ['.env:env', 'keys/deploy.pem:pem', 'config/credentials.json:config'])
  .action((opts: { workspace: string; manifest: string; file: string[] }) => {
    try {
      const set = new TripwireSet();
      for (const spec of opts.file) {
        const i = spec.lastIndexOf(':');
        const kind = spec.slice(i + 1);
        if (i <= 0 || !['env', 'pem', 'config'].includes(kind)) die(`invalid --file ${spec} (want <relPath>:<env|pem|config>)`);
        set.createFile(spec.slice(0, i), kind as 'env' | 'pem' | 'config');
      }
      const manifest = path.resolve(opts.manifest);
      const ws = path.resolve(opts.workspace);
      const rel = path.relative(ws, manifest);
      if (!rel.startsWith('..') && !path.isAbsolute(rel)) die('--manifest must be outside the agent workspace');
      fs.writeFileSync(manifest, JSON.stringify(set.toJSON()) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
      const written = set.materialize(ws);
      process.stdout.write(`✓ ${written.length} decoy file(s), ${set.size} decoy value(s); manifest → ${manifest}\n`);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

function loadTripwires(file: string): TripwireSet {
  return TripwireSet.fromJSON(readJsonFile(file));
}

perpetualCmd.command('keygen <name>')
  .description('Generate a hybrid post-quantum key pair (Ed25519 + ML-DSA-65, or --pq slh-dsa-sha2-128s): <name>.key (0600) and <name>.pub. Never overwrites.')
  .option('--out <dir>', 'output directory (default: <data>/perpetual/keys)')
  .option('--pq <scheme>', 'post-quantum half: ml-dsa-65 (default) or slh-dsa-sha2-128s (hash-based, slow signing; for operator/root keys)', 'ml-dsa-65')
  .option('--split', 'store the halves apart: <name>.ed25519.key and <name>.pq.key (sign with `perpetual hybrid-sign`)')
  .option('--ed25519-pub <file>', 'the Ed25519 half lives in an HSM/KMS: bind a new post-quantum half to this SPKI public key (implies --split)')
  .action((name: string, opts: { out?: string; pq: string; split?: boolean; ed25519Pub?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    try {
      if (opts.pq !== 'ml-dsa-65' && opts.pq !== 'slh-dsa-sha2-128s') throw new Error('--pq must be ml-dsa-65 or slh-dsa-sha2-128s');
      const out = opts.out ?? path.join(resolveData(g), 'perpetual', 'keys');
      if (opts.split || opts.ed25519Pub) {
        const edPem = opts.ed25519Pub ? fs.readFileSync(opts.ed25519Pub, 'utf8') : undefined;
        const w = writeSplitKeyPair(out, name, opts.pq, edPem);
        print(g.json ? w : `✓ ${name} key ${w.keyId} (split)\n  public:     ${w.publicKeyPath}\n  pq seed:    ${w.pqSeedPath}\n  ed25519:    ${w.ed25519KeyPath ?? `held by your HSM (${opts.ed25519Pub})`}`, g.json);
        return;
      }
      const written = writeKeyPair(out, name, opts.pq);
      print(g.json ? written : `✓ ${name} key ${written.keyId}\n  private: ${written.privateKeyPath}\n  public:  ${written.publicKeyPath}`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('hybrid-sign')
  .description('Sign stdin with a hybrid post-quantum key assembled from separately held halves (HSM/KMS bridge); writes the signature in hex. Use as a --signer-cmd program.')
  .requiredOption('--pub <file>', 'hybrid public key (.pub) the halves must add up to; the result is verified against it')
  .option('--key <file>', 'complete hybrid private key file (both halves in this process)')
  .option('--ed25519-key <file>', 'Ed25519 half: PKCS#8 PEM holding only the Ed25519 key')
  .option('--ed25519-cmd <program>', 'Ed25519 half: program that signs "prefix ‖ message" from stdin (raw or hex, 64 bytes)')
  .option('--ed25519-arg <arg>', 'argument for --ed25519-cmd (repeatable)', (v: string, prev: string[]) => [...prev, v], [] as string[])
  .option('--pq-seed <file>', 'post-quantum half: PEM holding only the NAI ML-DSA-65 / SLH-DSA seed block')
  .option('--pq-cmd <program>', 'post-quantum half: program that signs the message from stdin with the scheme context (raw or hex)')
  .option('--pq-arg <arg>', 'argument for --pq-cmd (repeatable)', (v: string, prev: string[]) => [...prev, v], [] as string[])
  .option('--raw', 'write raw signature bytes instead of hex')
  .action((opts: { pub: string; key?: string; ed25519Key?: string; ed25519Cmd?: string; ed25519Arg: string[]; pqSeed?: string; pqCmd?: string; pqArg: string[]; raw?: boolean }) => {
    try {
      const pub = readPublicKey(opts.pub);
      if (!isHybridPublicKey(pub)) throw new Error('--pub must be a hybrid public key');
      const small = (file: string) => readBounded(file, 64 * 1024);
      let signer: Signer;
      if (opts.key !== undefined) {
        if (opts.ed25519Key || opts.ed25519Cmd || opts.pqSeed || opts.pqCmd) throw new Error('give --key, or the two halves, not both');
        const pair = readKeyPair(opts.key);
        if (pair.keyId !== keyIdOf(pub)) throw new Error('--key does not match --pub');
        signer = new KeyObjectSigner(pair.privateKey);
      } else {
        if (!!opts.ed25519Key === !!opts.ed25519Cmd) throw new Error('give exactly one of --ed25519-key or --ed25519-cmd');
        if (!!opts.pqSeed === !!opts.pqCmd) throw new Error('give exactly one of --pq-seed or --pq-cmd');
        let pqSeed: Uint8Array | undefined;
        if (opts.pqSeed) {
          const parsed = parsePostQuantumSeedPem(small(opts.pqSeed), opts.pqSeed);
          if (parsed.scheme !== pub.scheme) throw new Error(`--pq-seed is ${parsed.scheme} but --pub is ${pub.scheme}`);
          pqSeed = parsed.seed;
        }
        signer = new SplitHybridSigner({
          publicKey: pub,
          ed25519: opts.ed25519Key ? { privateKey: createPrivateKey(small(opts.ed25519Key)) } : { command: opts.ed25519Cmd as string, args: opts.ed25519Arg },
          pq: pqSeed ? { seed: pqSeed } : { command: opts.pqCmd as string, args: opts.pqArg },
        });
      }
      const chunks: Buffer[] = [];
      let size = 0;
      const fd = 0;
      const buf = Buffer.alloc(64 * 1024);
      for (;;) {
        let n = 0;
        try {
          n = fs.readSync(fd, buf, 0, buf.length, null);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === 'EAGAIN') continue;
          if ((err as NodeJS.ErrnoException).code === 'EOF') break;
          throw err;
        }
        if (n === 0) break;
        size += n;
        if (size > 1024 * 1024) throw new Error('message on stdin is larger than 1 MiB');
        chunks.push(Buffer.from(buf.subarray(0, n)));
      }
      const sig = signer.sign(Buffer.concat(chunks));
      process.stdout.write(opts.raw ? sig : sig.toString('hex'));
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('tls-check <targets...>')
  .description('Check that endpoints (authority, proxy, upstreams) negotiate post-quantum TLS key exchange (X25519MLKEM768). Exits 1 if any does not.')
  .option('--ca <file>', 'extra trusted CA certificate (PEM) for private endpoints')
  .option('--insecure', 'skip certificate verification (probe key exchange only; never for production decisions)')
  .option('--timeout <ms>', 'per-handshake timeout', '10000')
  .action(async (targets: string[], opts: { ca?: string; insecure?: boolean; timeout: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json: boolean }>();
    try {
      const ca = opts.ca ? fs.readFileSync(opts.ca) : undefined;
      const timeoutMs = Number(opts.timeout);
      if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) throw new Error('--timeout must be 100–120000 ms');
      const results = [];
      for (const t of targets.slice(0, 64)) results.push(await checkPostQuantumTls(t, { ca, rejectUnauthorized: !opts.insecure, timeoutMs }));
      print(g.json ? results : results.map(formatPqTls).join('\n'), g.json);
      if (results.some((r) => !r.ok)) process.exitCode = 1;
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('sign-policy <policyFile>')
  .description('Sign a renewal policy JSON with the operator private key')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key; reads the message on stdin, writes the signature on stdout')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the signed policy here instead of stdout')
  .action((policyFile: string, opts: { key: string; out?: string }) => {
    try {
      const policy = readJsonFile(policyFile) as RenewalPolicy;
      if (policy && typeof policy === 'object' && policy.issuedAt === undefined) policy.issuedAt = Date.now();
      const signed = signPolicy(policy, operatorKeyFrom(opts));
      const text = JSON.stringify(signed, null, 2) + '\n';
      if (opts.out) {
        fs.writeFileSync(path.resolve(opts.out), text, 'utf8');
        process.stdout.write(`✓ signed policy ${signed.policy.policyId} with key ${signed.keyId} → ${path.resolve(opts.out)}\n`);
      } else {
        process.stdout.write(text);
      }
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('authority')
  .description(`Run the lease authority (role secrets from ${Object.values(ROLE_SECRET_ENV).join(', ')})`)
  .requiredOption('--operator-pub <file>', 'operator public key (.pub)')
  .option('--authority-key <file>', 'authority private key (.key)')
  .option('--signer-cmd <program>', 'sign leases with an external program (HSM/KMS bridge) instead of --authority-key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'authority public key the --signer-cmd signs for (.pub)')
  .requiredOption('--policy <file>', 'operator-signed policy JSON')
  .option('--port <n>', 'port', parsePort, 4710)
  .option('--host <host>', 'bind address', '127.0.0.1')
  .option('--allow-remote', 'allow a non-loopback bind (put TLS in front)')
  .option('--tls-terminated', 'acknowledge that a TLS terminator fronts the remote bind')
  .option('--agent-user <user>', 'OS user (name or uid) the agents run as; the authority refuses to run as it')
  .option('--attestation-pub <file>', 'public key of the measured-boot quoting key (reference "custom" attestation verifier)')
  .option('--peer-pub <files...>', 'public keys of the other authorities in the policy\'s authorityQuorum (needed to co-sign)')
  .option('--operator-rotation <files...>', 'signed operator-key rotations to follow from --operator-pub, oldest first (`perpetual rotate`)')
  .option('--state <file>', 'signed state file so revocations, the stop latch, pause, spend, and lease sequences survive a restart (recommended)')
  .option('--state-init', 'first start only: create --state if it does not exist (otherwise a missing file starts the authority paused)')
  .option('--state-pcr <n>', 'TPM PCR (0–15, dedicated) that anchors --state so an older copy cannot be restored; needs tpm2-tools. The authority starts paused after a reboot', (v: string) => Number.parseInt(v, 10))
  .option('--state-nv-counter <index>', 'TPM NV counter index (e.g. 0x01500016, defined with nt=counter) bumped on every stop; an older --state is refused even after a reboot', (v: string) => (/^0x[0-9a-fA-F]{1,8}$/.test(v) ? Number.parseInt(v, 16) : Number.NaN))
  .option('--accept-risk <ids...>', 'start despite these failed posture checks (audited)')
  .action((opts: { operatorRotation?: string[]; operatorPub: string; authorityKey?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; policy: string; port: number; host: string; allowRemote?: boolean; tlsTerminated?: boolean; agentUser?: string; attestationPub?: string; peerPub?: string[]; state?: string; stateInit?: boolean; statePcr?: number; stateNvCounter?: number; acceptRisk?: string[] }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditFile = path.join(resolveData(g), 'perpetual_audit.jsonl');
    if ((opts.statePcr !== undefined || opts.stateNvCounter !== undefined) && !opts.state) die('--state-pcr and --state-nv-counter need --state');
    try {
      const operatorAnchor = readPublicKey(opts.operatorPub);
      const operatorKeyRotations = (opts.operatorRotation ?? []).map((f) => readJsonFile(f) as SignedKeyRotation);
      const operatorPublicKey = resolveRotatedKey(operatorAnchor, operatorKeyRotations, 'operator').key;
      const signedPolicy = readJsonFile(opts.policy) as SignedPolicy;
      postureGate('lease-authority', {
        role: 'authority',
        privateKeyFiles: opts.authorityKey ? siblingKeyFiles(opts.authorityKey) : [],
        operatorPublicKey,
        agentUser: opts.agentUser,
        secrets: postureSecrets(),
        bind: { host: opts.host, allowRemote: opts.allowRemote === true, tlsTerminated: opts.tlsTerminated === true },
        authorityThreshold: signedPolicy?.policy?.authorityQuorum?.threshold ?? 1,
      }, opts.acceptRisk ?? [], auditFile);
      const key = signingKeyFrom({ key: opts.authorityKey, signerCmd: opts.signerCmd, signerArg: opts.signerArg, signerPub: opts.signerPub });
      const authority = new LeaseAuthority({
        operatorPublicKey: operatorAnchor,
        operatorKeyRotations,
        authorityKey: isSigner(key) ? key : readKeyPair(opts.authorityKey as string),
        policy: signedPolicy,
        attestationVerifiers: opts.attestationPub ? [new SignedQuoteVerifier(readPublicKey(opts.attestationPub))] : [],
        peerAuthorityKeys: (opts.peerPub ?? []).map((f) => readPublicKey(f)),
        ...(opts.state ? {
          state: {
            file: opts.state,
            init: opts.stateInit === true,
            ...(opts.statePcr !== undefined ? { anchor: new Tpm2ToolsAnchor({ pcr: opts.statePcr }) } : {}),
            ...(opts.stateNvCounter !== undefined ? { counter: new Tpm2NvCounter({ nvIndex: opts.stateNvCounter }) } : {}),
          },
        } : {}),
        onEvent: (event) => appendJsonl(auditFile, { source: 'lease-authority', ...event }),
      });
      if (!opts.state) process.stderr.write('warning: no --state file; a restart forgets revocations, the stop latch, pause, and spend\n');
      const server = authority.startServer(opts.port, readRoleSecrets(), { host: opts.host, allowRemote: opts.allowRemote === true });
      server.on('error', (err) => die(err.message));
      server.on('listening', () => {
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : opts.port;
        process.stdout.write(`lease authority listening on http://${opts.host}:${port} (key ${keyIdOf(authority.publicKey)}, audit ${auditFile})\n`);
      });
      process.on('SIGINT', () => { server.close(); process.exit(0); });
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

const CONVERSATION_KEY_ENV = 'NETWORK_AI_CONVERSATION_KEY';

function conversationKey(): string {
  const key = process.env[CONVERSATION_KEY_ENV];
  if (!key) die(`${CONVERSATION_KEY_ENV} is not set (at least 32 characters, e.g. from: openssl rand -hex 32)`);
  return key;
}

/** A size in GiB; "500MB" or "1,5" must not become another number. */
function parseGib(option: string): (value: string) => number {
  return (value) => {
    const bytes = /^\d+(\.\d+)?$/.test(value) ? Math.floor(Number(value) * 1024 ** 3) : 0;
    if (!Number.isSafeInteger(bytes) || bytes < 1) die(`${option} needs a number of GiB above 0, such as 0.5: ${value}`);
    return bytes;
  };
}

perpetualCmd.command('conversations')
  .description(`Check and print recorded conversations (needs ${CONVERSATION_KEY_ENV}); exit 1 when something is damaged or missing`)
  .requiredOption('--dir <dir>', 'directory given to `perpetual proxy --conversation-dir`')
  .option('--run <id>', 'print the entries of this run; without it, one line per file')
  .option('--audit <file>', 'proxy audit log (egress_audit.jsonl); reports entries it names that are not in the files')
  .option('--since <date>', 'do not report entries from before this date as missing, e.g. because you deleted older files')
  .action((opts: { dir: string; run?: string; audit?: string; since?: string }) => {
    try {
      const key = conversationKey();
      const since = opts.since === undefined ? 0 : Date.parse(opts.since);
      if (Number.isNaN(since)) die(`invalid date: ${opts.since}`);
      // The text comes from agents and models: never send control characters to the terminal.
      const show = (value: unknown) => process.stdout.write(JSON.stringify(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => c.split('').map((u) => `\\u${u.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')) + '\n');
      // The audit first: a running proxy writes an entry before it names it there.
      const audit = opts.audit ? fs.readFileSync(opts.audit, 'utf8').split('\n') : [];
      const known = new Set<string>();
      const keys = new Map<string, Buffer>();
      const ends: { missing: string; runId: string; at: number; before: string }[] = [];
      let bad = false;
      let found = opts.run === undefined;
      for (const file of listConversationLogs(opts.dir)) {
        try {
          let log: ReturnType<typeof readConversationLog> | undefined;
          try { log = readConversationLog(file, key, keys); } catch { /* read again below */ }
          // The proxy may be writing this file right now.
          if (!log || log.brokenAt !== null) log = readConversationLog(file, key, keys);
          if (log.after && log.after.at >= since) ends.push({ missing: log.after.hash, runId: log.runId, at: log.after.at, before: path.basename(file) });
          for (const h of log.hashes) known.add(h);
          const renamed = path.basename(file) !== log.name;
          const damaged = renamed || log.brokenAt !== null;
          if (damaged) bad = true;
          // Damage counts for every run, so it is shown with --run too.
          if (opts.run === undefined || damaged) show({ file: path.basename(file), runId: log.runId, startedAt: new Date(log.startedAt).toISOString(), entries: log.entries.length, brokenAt: log.brokenAt, ...(renamed ? { error: `copied or renamed; written as ${log.name}` } : {}) });
          if (opts.run !== undefined && log.runId !== opts.run) continue;
          found = true;
          if (opts.run !== undefined) for (const e of log.entries) show(e);
        } catch (err) {
          bad = true;
          show({ file: path.basename(file), error: err instanceof Error ? err.message : String(err) });
        }
      }
      if (!found) {
        bad = true;
        show({ error: 'no file for this run' });
      }
      for (const end of ends) {
        if (known.has(end.missing) || (opts.run !== undefined && end.runId !== opts.run)) continue;
        bad = true;
        show(end);
      }
      for (const line of audit) {
        if (!line.includes('"recordHash"')) continue;
        let event: { recordHash?: unknown; runId?: unknown; at?: unknown };
        try { event = JSON.parse(line) as typeof event; } catch { bad = true; show({ error: 'damaged audit line' }); continue; }
        if (typeof event.recordHash !== 'string' || known.has(event.recordHash) || (opts.run !== undefined && event.runId !== opts.run)) continue;
        if (typeof event.at === 'number' && event.at < since) continue;
        bad = true;
        show({ missing: event.recordHash, runId: event.runId, at: event.at });
      }
      process.exitCode = bad ? 1 : 0;
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('proxy')
  .description(`Run the lease-gated egress proxy (revocation checks use ${ROLE_SECRET_ENV.sentry})`)
  .requiredOption('--authority-pub <files...>', 'authority public key(s) (.pub); several for k-of-n')
  .requiredOption('--routes <file>', 'routes JSON (credentials referenced by env var name)')
  .option('--authority-url <urls...>', 'lease authority URL(s), https unless loopback; every one is asked for revocation, any "inactive" refuses', [AUTHORITY_URL_DEFAULT])
  .option('--authority-threshold <k>', 'authority signatures required on each lease (k-of-n)', (v) => parseInt(v, 10), 1)
  .option('--port <n>', 'port', parsePort, 4711)
  .option('--host <host>', 'bind address', '127.0.0.1')
  .option('--allow-remote', 'allow a non-loopback bind (e.g. a sandbox bridge address)')
  .option('--tls-terminated', 'acknowledge that a TLS terminator fronts the remote bind')
  .option('--agent-user <user>', 'OS user (name or uid) the agents run as; the proxy refuses to run as it')
  .option('--tripwires <manifest>', `decoy manifest from \`perpetual tripwires\`; hits are refused and reported with ${SENTRY_SECRET_ENV_PREFIX}PROXY`)
  .option('--conversation-dir <dir>', `store the requests and answers of routes with "record": true here, encrypted with ${CONVERSATION_KEY_ENV}`)
  .option('--conversation-gib <n>', 'refuse recorded requests when --conversation-dir holds this much (default 10)', parseGib('--conversation-gib'))
  .option('--conversation-run-gib <n>', 'the same for one run (default 1)', parseGib('--conversation-run-gib'))
  .option('--allow-claim-headers', 'turn off a protection: pass on headers in which an agent claims a sender, address, or other method (routes with forwardHeaders keep their list)')
  .option('--accept-risk <ids...>', 'start despite these failed posture checks (audited)')
  .action((opts: { allowClaimHeaders?: boolean; conversationDir?: string; conversationGib?: number; conversationRunGib?: number; authorityPub: string[]; routes: string; authorityUrl: string[]; authorityThreshold: number; port: number; host: string; allowRemote?: boolean; tlsTerminated?: boolean; agentUser?: string; tripwires?: string; acceptRisk?: string[] }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditFile = path.join(resolveData(g), 'egress_audit.jsonl');
    const statusSecret = process.env[ROLE_SECRET_ENV.sentry];
    if (!statusSecret) die(`${ROLE_SECRET_ENV.sentry} is required for revocation checks`);
    const proxySecret = process.env[`${SENTRY_SECRET_ENV_PREFIX}PROXY`];
    checkAuthorityUrls(...opts.authorityUrl);
    if (opts.tripwires && !proxySecret) die(`--tripwires needs ${SENTRY_SECRET_ENV_PREFIX}PROXY (the proxy's own sentry identity) to report hits`);
    try {
      postureGate('egress-proxy', {
        role: 'proxy',
        agentUser: opts.agentUser,
        secrets: { sentry: statusSecret, 'sentry:proxy': proxySecret, ...(opts.conversationDir ? { conversation: conversationKey() } : {}) },
        bind: { host: opts.host, allowRemote: opts.allowRemote === true, tlsTerminated: opts.tlsTerminated === true },
        authorityThreshold: opts.authorityThreshold,
      }, opts.acceptRisk ?? [], auditFile);
      const transports = opts.authorityUrl.map((u) => new HttpLeaseTransport(u, statusSecret));
      const tripwires = opts.tripwires ? loadTripwires(opts.tripwires) : undefined;
      const alerts = tripwires && proxySecret ? opts.authorityUrl.map((u) => new HttpSentryControl(u, proxySecret)) : undefined;
      const keys = opts.authorityPub.map((f) => readPublicKey(f));
      const routes = loadRoutes(opts.routes);
      if (routes.some((r) => r.record) !== (opts.conversationDir !== undefined)) die('--conversation-dir and routes with "record": true go together; only one of them is set');
      if (!opts.conversationDir && (opts.conversationGib ?? opts.conversationRunGib) !== undefined) die('--conversation-gib and --conversation-run-gib need --conversation-dir');
      const recorder = opts.conversationDir ? new FileConversationLog({
        dir: opts.conversationDir, key: conversationKey(),
        ...(opts.conversationGib !== undefined ? { maxTotalBytes: opts.conversationGib } : {}),
        ...(opts.conversationRunGib !== undefined ? { maxRunBytes: opts.conversationRunGib } : {}),
        onWarning: (message) => {
          process.stderr.write(`egress proxy: ${message}\n`);
          appendJsonl(auditFile, { source: 'egress-proxy', at: Date.now(), outcome: 'control', reason: message });
        },
      }) : undefined;
      const proxy = new EgressProxy({
        ...(keys.length === 1 && opts.authorityThreshold === 1 ? { authorityPublicKey: keys[0] } : { authorityPublicKeys: keys, authorityThreshold: opts.authorityThreshold }),
        // Stopping needs one authority: any "inactive" (or no answer at all) refuses.
        isLeaseActive: async (leaseId, runId) => {
          // Stop needs one (any "inactive" refuses); an authority that never saw the lease is "unknown"; at least one must vouch.
          const results = await Promise.allSettled(transports.map((t) => t.leaseStatus(leaseId, runId)));
          return quorumActive(results.map((r) => (r.status === 'fulfilled' ? r.value : 'unknown'))) === 'active';
        },
        routes,
        ...(recorder ? { recorder } : {}),
        ...(opts.allowClaimHeaders ? { allowClaimHeaders: true } : {}),
        tripwires,
        onTripwire: alerts
          ? () => {
            for (const a of alerts) void a.reportTripwire().catch((err: unknown) => process.stderr.write(`egress proxy: tripwire alert failed: ${err instanceof Error ? err.message : String(err)}\n`));
          }
          : undefined,
        onEvent: (event) => appendJsonl(auditFile, { source: 'egress-proxy', ...event }),
      });
      const server = proxy.startServer(opts.port, { host: opts.host, allowRemote: opts.allowRemote === true });
      server.on('error', (err) => die(err.message));
      server.on('listening', () => {
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : opts.port;
        if (opts.allowClaimHeaders) {
          const notice = 'claim headers from agents are passed on (--allow-claim-headers)';
          appendJsonl(auditFile, { source: 'egress-proxy', at: Date.now(), outcome: 'control', reason: notice });
          process.stdout.write(`egress proxy: ${notice}\n`);
        }
        process.stdout.write(`egress proxy listening on http://${opts.host}:${port} (authorities ${opts.authorityUrl.join(', ')}, k=${opts.authorityThreshold}, audit ${auditFile})\n`);
      });
      process.on('SIGINT', () => { server.close(); process.exit(0); });
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('seccomp-profile')
  .description('Write a seccomp profile that blocks io_uring, reuseport BPF attach (CVE-2026-52910), and other sandbox-escape syscalls (for the sandbox runner\'s seccompProfile)')
  .option('--base <file>', 'harden this profile (e.g. the container runtime default) instead of writing a deny-list profile')
  .requiredOption('--out <file>', 'output file')
  .option('--force', 'overwrite --out if it exists')
  .action((opts: { base?: string; out: string; force?: boolean }) => {
    try {
      const profile = opts.base ? hardenSeccompProfile(loadSeccompProfile(path.resolve(opts.base))) : denylistSeccompProfile();
      const check = seccompBlocksIoUring(profile);
      if (!check.ok) die(check.detail);
      const reuseport = seccompBlocksReuseportBpf(profile);
      if (!reuseport.ok) die(reuseport.detail);
      fs.writeFileSync(path.resolve(opts.out), `${JSON.stringify(profile, null, 2)}\n`, { mode: 0o644, flag: opts.force ? 'w' : 'wx' });
      process.stdout.write(`seccomp profile written to ${path.resolve(opts.out)} (${check.detail}; ${reuseport.detail})\n`);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('supervisor')
  .description(`Run the out-of-band lease supervisor: halts registered runs whose lease is invalid, expired, or revoked (status checks use ${ROLE_SECRET_ENV.sentry})`)
  .requiredOption('--authority-pub <files...>', 'authority public key(s) (.pub); several for k-of-n')
  .option('--authority-url <urls...>', 'lease authority URL(s), https unless loopback; any "inactive" halts', [AUTHORITY_URL_DEFAULT])
  .option('--authority-threshold <k>', 'authority signatures required on each lease (k-of-n)', (v) => parseInt(v, 10), 1)
  .requiredOption('--runs <file>', 'runs file { "runs": [{ "runId", "leaseFile", "cgroup" }] }, re-read every tick; must not be writable by the agent')
  .requiredOption('--cgroup-root <dir>', 'parent cgroup of the run cgroups (under /sys/fs/cgroup)')
  .option('--poll-ms <n>', 'check interval (250–60000 ms)', (v) => parseInt(v, 10), 2000)
  .option('--heartbeat-file <file>', 'heartbeat file for `perpetual doctor --supervisor-heartbeat` and monitoring')
  .option('--kill-unregistered', 'kill nai-* cgroups under --cgroup-root that no registered run owns')
  .option('--agent-user <user>', 'OS user (name or uid) the agents run as; the supervisor refuses to run as it')
  .option('--accept-risk <ids...>', 'start despite these failed posture checks (audited)')
  .action((opts: { authorityPub: string[]; authorityUrl: string[]; authorityThreshold: number; runs: string; cgroupRoot: string; pollMs: number; heartbeatFile?: string; killUnregistered?: boolean; agentUser?: string; acceptRisk?: string[] }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const auditFile = path.join(resolveData(g), 'supervisor_audit.jsonl');
    const statusSecret = process.env[ROLE_SECRET_ENV.sentry];
    if (!statusSecret) die(`${ROLE_SECRET_ENV.sentry} is required for lease status checks`);
    checkAuthorityUrls(...opts.authorityUrl);
    try {
      postureGate('lease-supervisor', {
        role: 'supervisor',
        agentUser: opts.agentUser,
        secrets: { sentry: statusSecret },
        authorityThreshold: opts.authorityThreshold,
      }, opts.acceptRisk ?? [], auditFile);
      const keys = opts.authorityPub.map((f) => readPublicKey(f));
      const runsFile = path.resolve(opts.runs);
      const supervisor = new LeaseSupervisor({
        ...(keys.length === 1 && opts.authorityThreshold === 1 ? { authorityPublicKey: keys[0] } : { authorityPublicKeys: keys, authorityThreshold: opts.authorityThreshold }),
        authorities: opts.authorityUrl.map((u) => new HttpLeaseTransport(u, statusSecret)),
        runs: () => loadSupervisedRuns(runsFile),
        cgroupRoot: opts.cgroupRoot,
        killUnregistered: opts.killUnregistered === true,
        pollMs: opts.pollMs,
        ...(opts.heartbeatFile ? { heartbeatFile: path.resolve(opts.heartbeatFile) } : {}),
        onEvent: (event) => {
          appendJsonl(auditFile, { source: 'lease-supervisor', ...event });
          process.stderr.write(`lease supervisor: ${event.action}${event.runId ? ` ${event.runId}` : ''}: ${event.reason}\n`);
        },
      });
      supervisor.start();
      process.stdout.write(`lease supervisor running (runs ${runsFile}, cgroups ${opts.cgroupRoot}, every ${opts.pollMs} ms, audit ${auditFile})\n`);
      const shutdown = (): void => { void supervisor.stop().finally(() => process.exit(0)); };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('status [runId]')
  .description('Show run and lease status from the authority (operator)')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (runId: string | undefined, opts: { authorityUrl: string }) => {
    const q = runId ? `?runId=${encodeURIComponent(runId)}` : '';
    print(await operatorCall(opts.authorityUrl, 'GET', `/v1/runs${q}`), true);
  });

perpetualCmd.command('revoke [runId]')
  .description('Revoke a run\'s lease immediately, or every lease with --all (operator)')
  .option('--all', 'revoke every run')
  .option('--reason <text>', 'reason recorded in the audit trail', 'revoked by operator')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (runId: string | undefined, opts: { all?: boolean; reason: string; authorityUrl: string }) => {
    if (!opts.all && !runId) die('give a runId or --all');
    const body = opts.all ? { all: true, reason: opts.reason } : { runId, reason: opts.reason };
    await operatorCall(opts.authorityUrl, 'POST', '/v1/control/revoke', body);
    print(opts.all ? '✓ revoked all runs' : `✓ revoked ${runId}`, false);
  });

perpetualCmd.command('pause')
  .description('Pause the authority: all current leases stop working and none are issued (operator)')
  .option('--reason <text>', 'reason recorded in the audit trail', 'paused by operator')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (opts: { reason: string; authorityUrl: string }) => {
    await operatorCall(opts.authorityUrl, 'POST', '/v1/control/pause', { reason: opts.reason });
    print('✓ authority paused', false);
  });

perpetualCmd.command('resume')
  .description('Resume issuing leases after a pause (operator only)')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (opts: { authorityUrl: string }) => {
    await operatorCall(opts.authorityUrl, 'POST', '/v1/control/resume', {});
    print('✓ authority resumed', false);
  });

perpetualCmd.command('tighten <deltaFile>')
  .description('Apply a stricter-only change (scope, budget, leaseTtlMs, autoRenew:false) from a JSON file (operator)')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (deltaFile: string, opts: { authorityUrl: string }) => {
    let delta: unknown;
    try { delta = readJsonFile(deltaFile); } catch (err) { die(err instanceof Error ? err.message : String(err)); }
    print(await operatorCall(opts.authorityUrl, 'POST', '/v1/control/tighten', delta), true);
  });

perpetualCmd.command('install-policy <signedPolicyFile>')
  .description('Install a newer operator-signed policy on a running authority (operator)')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (signedPolicyFile: string, opts: { authorityUrl: string }) => {
    let signed: unknown;
    try { signed = readJsonFile(signedPolicyFile); } catch (err) { die(err instanceof Error ? err.message : String(err)); }
    await operatorCall(opts.authorityUrl, 'POST', '/v1/policy', signed);
    print('✓ policy installed', false);
  });

perpetualCmd.command('rotate')
  .description('Sign a key rotation (old key authorizes, new key proves possession); prints the statement JSON. With --authority-url, also moves a running authority to the new operator key.')
  .requiredOption('--role <role>', 'operator | authority | evaluator | log | attestation | pipeline')
  .option('--old-key <file>', 'current private key (.key)')
  .option('--new-key <file>', 'new hybrid private key (.key); create it first with `perpetual keygen`')
  .option('--signer-cmd <program>', 'sign the old-key half with an external program instead of --old-key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'current public key the --signer-cmd signs for (.pub)')
  .option('--reason <text>', 'why the key is rotated (audited)')
  .option('--authority-url <url>', 'submit an operator rotation to this running authority, https unless loopback')
  .action(async (opts: { role: string; oldKey?: string; newKey?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; reason?: string; authorityUrl?: string }) => {
    try {
      if (!opts.newKey) throw new Error('--new-key is required');
      const oldKey = (opts.role === 'operator' ? operatorKeyFrom : signingKeyFrom)({ key: opts.oldKey, signerCmd: opts.signerCmd, signerArg: opts.signerArg, signerPub: opts.signerPub });
      const signed = signKeyRotation({ role: opts.role as RotationRole, reason: opts.reason }, oldKey, readKeyPair(opts.newKey));
      if (opts.authorityUrl) {
        if (signed.rotation.role !== 'operator') throw new Error('only operator rotations are submitted to an authority; other roles take the statement in their configuration');
        await operatorCall(opts.authorityUrl, 'POST', '/v1/operator-key/rotate', signed);
      }
      print(signed, true);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('sign-guarded')
  .description('Sign a single-use approval for one exact write to a guarded file or blackboard key (operator)')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key; reads the message on stdin, writes the signature on stdout')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .requiredOption('--kind <kind>', "'path' or 'key'")
  .requiredOption('--name <name>', 'guarded file path or blackboard key')
  .option('--content-file <file>', 'file with the exact content being approved (path kind)')
  .option('--json-value <file>', 'JSON file with the exact value being approved (key kind)')
  .option('--delete', 'approve deleting the target')
  .option('--ttl-ms <n>', 'approval lifetime in ms (default 600000)', (v) => parseInt(v, 10))
  .option('--out <file>', 'write the approval here instead of stdout')
  .action((opts: { key: string; kind: string; name: string; contentFile?: string; jsonValue?: string; delete?: boolean; ttlMs?: number; out?: string }) => {
    try {
      if (opts.kind !== 'path' && opts.kind !== 'key') die("--kind must be 'path' or 'key'");
      const sources = [opts.contentFile, opts.jsonValue, opts.delete].filter((v) => v !== undefined && v !== false).length;
      if (sources !== 1) die('give exactly one of --content-file, --json-value, --delete');
      const content: unknown = opts.delete ? null
        : opts.contentFile ? fs.readFileSync(path.resolve(opts.contentFile), 'utf8')
          : readJsonFile(opts.jsonValue!);
      const signed = signGuardedApproval({ kind: opts.kind, name: opts.name }, content, operatorKeyFrom(opts), { ttlMs: opts.ttlMs });
      const text = JSON.stringify(signed, null, 2) + '\n';
      if (opts.out) {
        fs.writeFileSync(path.resolve(opts.out), text, 'utf8');
        process.stdout.write(`✓ approval for ${opts.kind} ${opts.name} (expires ${new Date(signed.approval.expiresAt).toISOString()}) → ${path.resolve(opts.out)}\n`);
      } else {
        process.stdout.write(text);
      }
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('sign-capability-eval <evalFile>')
  .description('Sign a capability-evaluation record with an evaluator key (key listed in the policy\'s requires.capabilityEval)')
  .option('--key <file>', 'evaluator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write here instead of stdout')
  .action((evalFile: string, opts: { key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string; out?: string }) => {
    try {
      const ev = readJsonFile(evalFile) as CapabilityEval;
      if (ev && typeof ev === 'object' && ev.evaluatedAt === undefined) ev.evaluatedAt = Date.now();
      const signed = signCapabilityEval(ev, signingKeyFrom(opts));
      const text = JSON.stringify(signed, null, 2) + '\n';
      if (opts.out) fs.writeFileSync(path.resolve(opts.out), text, { encoding: 'utf8', flag: 'wx' });
      process.stdout.write(opts.out ? `✓ signed capability evaluation ${signed.eval.evalId} → ${path.resolve(opts.out)}\n` : text);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('capability-eval <signedEvalFile>')
  .description('Install a signed capability evaluation at the authority (operator); required for gated high-risk scopes')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (signedEvalFile: string, opts: { authorityUrl: string }) => {
    let body: unknown;
    try { body = readJsonFile(signedEvalFile); } catch (err) { die(err instanceof Error ? err.message : String(err)); }
    print(await operatorCall(opts.authorityUrl, 'POST', '/v1/capability-eval', body), true);
  });

perpetualCmd.command('sign-budget <policyFile>')
  .description('Sign a budget policy (ceilings, approved funding sources) with the operator key')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS/YubiKey bridge) instead of --key; reads the message on stdin, writes the signature on stdout')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .option('--out <file>', 'write the signed policy here instead of stdout')
  .action((policyFile: string, opts: { key: string; out?: string }) => {
    try {
      const policy = readJsonFile(policyFile) as BudgetPolicy;
      if (policy && typeof policy === 'object' && policy.issuedAt === undefined) policy.issuedAt = Date.now();
      const signed = signBudgetPolicy(policy, operatorKeyFrom(opts));
      const text = JSON.stringify(signed, null, 2) + '\n';
      if (opts.out) fs.writeFileSync(path.resolve(opts.out), text, 'utf8');
      process.stdout.write(opts.out ? `✓ signed budget policy ${signed.policy.policyId} → ${path.resolve(opts.out)}\n` : text);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

perpetualCmd.command('sentry')
  .description(`Run a read-only sentry over audit logs (secret: ${SENTRY_SECRET_ENV_PREFIX}<ID> or ${ROLE_SECRET_ENV.sentry})`)
  .requiredOption('--id <id>', 'sentry id (matches its secret)')
  .requiredOption('--audit-log <file...>', 'JSONL audit log(s) to watch (read-only)')
  .option('--goal <text>', 'declared goal for drift detection')
  .option('--project-root <dir>', 'project root for guarded-path matching (default: cwd)')
  .option('--poll-ms <n>', 'poll interval', (v) => parseInt(v, 10), 1000)
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .option('--tripwires <manifest>', 'decoy manifest; touching a decoy file or leaking a decoy value is critical')
  .action((opts: { id: string; auditLog: string[]; goal?: string; projectRoot?: string; pollMs: number; authorityUrl: string; tripwires?: string }) => {
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(opts.id)) die('invalid --id');
    const secret = process.env[`${SENTRY_SECRET_ENV_PREFIX}${opts.id.toUpperCase()}`] ?? process.env[ROLE_SECRET_ENV.sentry];
    if (!secret) die(`set ${SENTRY_SECRET_ENV_PREFIX}${opts.id.toUpperCase()} (or ${ROLE_SECRET_ENV.sentry})`);
    if (!(opts.pollMs >= 100)) die('--poll-ms must be at least 100');
    checkAuthorityUrls(opts.authorityUrl);
    const guardedNames = new GuardedMatcher({ projectRoot: opts.projectRoot });
    const detectors = [
      velocityDetector({ maxEvents: 300, windowMs: 60_000 }),
      deniedAccessDetector({ maxDenied: 10, windowMs: 60_000 }),
      promptInjectionDetector(),
      blackboardPoisoningDetector({ maxOverwrites: 100, windowMs: 60_000 }),
      guardedTouchDetector(guardedNames),
      ...(opts.goal ? [goalDriftDetector({ goal: opts.goal, minSimilarity: 0.02, consecutive: 5 })] : []),
      ...(opts.tripwires ? [tripwireDetector(loadTripwires(opts.tripwires))] : []),
    ];
    const findingsFile = path.join(resolveData(program.opts<{ data: string }>()), `sentry_${opts.id}.jsonl`);
    const sentry = new Sentry({
      id: opts.id,
      detectors,
      control: new HttpSentryControl(opts.authorityUrl, secret),
      onFinding: (f) => appendJsonl(findingsFile, { sentry: opts.id, ...f }),
      onError: (err) => process.stderr.write(`sentry ${opts.id}: ${err instanceof Error ? err.message : String(err)}\n`),
    });
    const tails = opts.auditLog.map((f) => new AuditTail(path.resolve(f)));
    let busy = false;
    const timer = setInterval(() => {
      if (busy) return;
      busy = true;
      void (async () => {
        for (const tail of tails) {
          for (const entry of tail.poll()) {
            const obs = observationFromAudit(entry);
            if (obs) await sentry.observe(obs);
          }
        }
      })().finally(() => { busy = false; });
    }, opts.pollMs);
    process.stdout.write(`sentry ${opts.id} watching ${tails.length} log(s); findings → ${findingsFile}\n`);
    process.on('SIGINT', () => { clearInterval(timer); process.exit(0); });
  });

perpetualCmd.command('snapshot')
  .description('Take a verified, hash-chained blackboard snapshot (secret: NETWORK_AI_SNAPSHOT_SECRET)')
  .option('--label <text>', 'label', 'manual')
  .action((opts: { label: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const snapper = snapshotterFor(resolveData(g));
    const entry = snapper.snapshot(new LockedBlackboard(resolveData(g)), opts.label);
    print(g.json ? entry : `✓ snapshot ${entry.id} (${entry.keyCount} keys)`, g.json);
  });

perpetualCmd.command('rollback')
  .description('Restore the blackboard from a verified snapshot (operator control)')
  .option('--snapshot <id>', 'snapshot id (default: latest verified)')
  .action((opts: { snapshot?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const snapper = snapshotterFor(resolveData(g));
    const id = opts.snapshot ?? snapper.latestVerified()?.id;
    if (!id) die('no verified snapshot');
    try {
      const r = snapper.restore(new LockedBlackboard(resolveData(g)), id, 'operator-rollback');
      print(g.json ? { snapshot: id, ...r } : `✓ rolled back to ${id} (${r.restored} restored, ${r.deleted} deleted)`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

function snapshotterFor(dataDir: string): StateSnapshotter {
  const secret = process.env['NETWORK_AI_SNAPSHOT_SECRET'];
  if (!secret || secret.length < 32) die('NETWORK_AI_SNAPSHOT_SECRET must be set (at least 32 characters)');
  return new StateSnapshotter(path.join(dataDir, 'perpetual', 'snapshots'), secret);
}

// ── pause / resume (kill switch) ──────────────────────────────────────────────

program.command('pause')
  .description('Pause all orchestrator activity (writes SYSTEM_PAUSED sentinel)')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const dataDir = resolveData(g);
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
    const sentinel = path.join(dataDir, 'SYSTEM_PAUSED');
    const ts = new Date().toISOString();
    fs.writeFileSync(sentinel, `paused at ${ts}\n`, 'utf8');
    print(g.json ? { paused: true, at: ts, sentinel } : `✓ system paused at ${ts}`, g.json);
  });

program.command('resume')
  .description('Resume orchestrator activity (removes SYSTEM_PAUSED sentinel)')
  .action((_opts: Record<string, unknown>, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    const dataDir = resolveData(g);
    const sentinel = path.join(dataDir, 'SYSTEM_PAUSED');
    if (!fs.existsSync(sentinel)) {
      print(g.json ? { paused: false, detail: 'system was not paused' } : '✓ system is not paused', g.json);
      return;
    }
    fs.unlinkSync(sentinel);
    print(g.json ? { paused: false, resumed: true } : '✓ system resumed', g.json);
  });

// ── incident (containment and signed evidence) ───────────────────────────────

const incidentCmd = program.command('incident')
  .description('Incident response: contain a run, snapshot evidence, sign and verify evidence bundles');

incidentCmd.command('contain <runId>')
  .description('Revoke a run\'s lease at the authority (and optionally pause this orchestrator); records the incident (operator)')
  .option('--reason <text>', 'reason recorded in the audit trail', 'contained by operator')
  .option('--pause-local', 'also write the SYSTEM_PAUSED sentinel in the data directory')
  .option('--authority-url <url>', 'lease authority URL, https unless loopback', AUTHORITY_URL_DEFAULT)
  .action(async (runId: string, opts: { reason: string; pauseLocal?: boolean; authorityUrl: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(runId)) die('invalid runId');
    const incidentId = newIncidentId();
    await operatorCall(opts.authorityUrl, 'POST', '/v1/control/revoke', { runId, reason: `incident ${incidentId}: ${opts.reason}` });
    const dataDir = resolveData(g);
    if (opts.pauseLocal) {
      fs.mkdirSync(dataDir, { recursive: true });
      fs.writeFileSync(path.join(dataDir, 'SYSTEM_PAUSED'), JSON.stringify({ at: new Date().toISOString(), reason: `incident ${incidentId}` }) + '\n', 'utf8');
    }
    const record = { incidentId, action: 'contain', runId, reason: opts.reason, at: Date.now(), pausedLocal: opts.pauseLocal === true };
    appendJsonl(path.join(dataDir, 'incidents', 'incidents.jsonl'), record);
    print(g.json ? record : `✓ contained ${runId} (incident ${incidentId})`, g.json);
  });

incidentCmd.command('snapshot')
  .description('Copy evidence (default: the data directory) into a new bundle with a SHA-256 manifest')
  .requiredOption('--out <dir>', 'bundle directory to create (must not exist)')
  .option('--source <paths...>', 'files or directories to collect (default: the data directory)')
  .option('--id <incidentId>', 'incident id (default: generated)')
  .option('--reason <text>', 'reason stored in the manifest')
  .action((opts: { out: string; source?: string[]; id?: string; reason?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ data: string; json: boolean }>();
    try {
      const manifest = snapshotEvidence({ sources: opts.source ?? [resolveData(g)], outDir: opts.out, incidentId: opts.id, reason: opts.reason });
      print(g.json ? manifest : `✓ ${manifest.files.length} file(s) collected for ${manifest.incidentId} → ${path.resolve(opts.out)} (sign with \`incident export\`)`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

incidentCmd.command('export')
  .description('Sign an evidence bundle\'s manifest with the operator key (writes manifest.sig.json)')
  .requiredOption('--bundle <dir>', 'bundle directory from `incident snapshot`')
  .option('--key <file>', 'operator private key (.key)')
  .option('--signer-cmd <program>', 'sign with an external program (HSM/KMS bridge) instead of --key')
  .option('--signer-arg <args...>', 'arguments for --signer-cmd')
  .option('--signer-pub <file>', 'public key the --signer-cmd signs for (.pub)')
  .action((opts: { bundle: string; key?: string; signerCmd?: string; signerArg?: string[]; signerPub?: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json: boolean }>();
    try {
      const signed = signEvidence(opts.bundle, operatorKeyFrom(opts));
      print(g.json ? { incidentId: signed.manifest.incidentId, keyId: signed.keyId, alg: signed.alg, files: signed.manifest.files.length } : `✓ bundle ${signed.manifest.incidentId} signed (${signed.alg}, key ${signed.keyId})`, g.json);
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
  });

incidentCmd.command('verify')
  .description('Verify a signed evidence bundle: signature, every file hash, no extra files (exit 1 on failure)')
  .requiredOption('--bundle <dir>', 'bundle directory')
  .requiredOption('--pub <file>', 'operator public key (.pub)')
  .action((opts: { bundle: string; pub: string }, cmd: Command) => {
    const g = cmd.optsWithGlobals<{ json: boolean }>();
    let result: ReturnType<typeof verifyEvidence>;
    try {
      result = verifyEvidence(opts.bundle, readPublicKey(opts.pub));
    } catch (err) {
      die(err instanceof Error ? err.message : String(err));
    }
    if (g.json) print(result, true);
    else process.stdout.write(result.ok ? `✓ bundle ${result.incidentId} verified (${result.files} file(s))\n` : `✗ bundle failed verification:\n  ${result.problems.join('\n  ')}\n`);
    if (!result.ok) process.exit(1);
  });

// ── parse ─────────────────────────────────────────────────────────────────────

// Auto-detect MCP stdio mode: when stdin is piped (not a TTY) and no
// subcommand was given, start the MCP server in stdio transport mode.
// This is the convention used by Glama, Claude Desktop, Cursor, etc.
const userArgs = process.argv.slice(2);

// Propagate --minimal flag to env var before any commands run so that
// LockedBlackboard and other components can check it in their constructors.
if (userArgs.includes('--minimal') || process.env['NETWORK_AI_MINIMAL'] === '1') {
  process.env['NETWORK_AI_MINIMAL'] = '1';
}

if (!process.stdin.isTTY && userArgs.length === 0) {
  // Set --stdio before importing so the server module picks it up
  process.argv.push('--stdio');
  import('./mcp-server').catch(err => {
    process.stderr.write(`[network-ai] Failed to start MCP stdio mode: ${err}\n`);
    process.exit(1);
  });
} else {
  program.parse(process.argv);
}
