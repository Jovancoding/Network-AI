/**
 * test-unanswered-alerts.ts — what happens to a critical alert that nobody
 * answers: signed confirmations, reminders, paused agents (`PauseGuard`), and
 * monitors that stop signing in.
 */

import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { spawn, spawnSync } from 'child_process';
import { randomBytes } from 'crypto';
import { AuthGuardian, createSwarmOrchestrator } from './index';
import { AgentRuntime } from './lib/agent-runtime';
import { BlastRadiusGovernor, composeGovernors, type SecurityEvent } from './lib/defence';
import {
  DirectiveVerifier, EscalationClient, EscalationLedger, PauseGuard, signDirective, startEscalationServer, verifyLedgerFile,
  type DirectiveBody, type EscalationLedgerOptions, type EscalationMessage, type EscalationReport, type PauseEvent, type SignedDirective,
} from './lib/governance';
import { generateSigningKeyPair, readPublicKey, writeKeyPair } from './lib/perpetual';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, label: string, detail = ''): void {
  if (cond) { passed++; process.stdout.write(`  ✓ ${label}\n`); return; }
  failed++;
  failures.push(`${label}: ${detail || 'assertion failed'}`);
  process.stdout.write(`  ✗ ${label} — ${detail || 'assertion failed'}\n`);
}
function section(name: string): void { process.stdout.write(`\n${name}\n`); }
function errorOf(fn: () => unknown): string { try { fn(); return ''; } catch (e) { return (e as Error).message || 'error'; } }
async function until(cond: () => boolean | Promise<boolean>, ms = 8_000): Promise<boolean> { const end = Date.now() + ms; while (!(await cond())) { if (Date.now() > end) return false; await new Promise((r) => setTimeout(r, 20)); } return true; }

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-unanswered-'));
const operator = generateSigningKeyPair();
const stranger = generateSigningKeyPair();
const SECRET = randomBytes(32).toString('hex');
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const monitor = { name: 'watcher', role: 'monitor' as const };
const agent = { name: 'worker', role: 'agent' as const };
const id = (): string => randomBytes(16).toString('hex');
let files = 0;

function critical(over: Partial<EscalationReport> = {}): EscalationReport {
  return { id: id(), severity: 'critical', kind: 'sandbox-escape', subject: 'agent-7', agentId: 'agent-7', summary: 'left its sandbox', ...over };
}

interface Rig { ledger: EscalationLedger; sent: EscalationMessage[]; events: SecurityEvent[]; clock: { at: number }; file: string; fail: { on: boolean }; reopen: (over?: Partial<EscalationLedgerOptions>) => Rig; tick: (ms: number, step?: number) => Promise<void> }
function rig(over: Partial<EscalationLedgerOptions> = {}, file = path.join(root, `ledger-${++files}.jsonl`), clock = { at: Date.now() }): Rig {
  const sent: EscalationMessage[] = [];
  const events: SecurityEvent[] = [];
  const fail = { on: false };
  const ledger = new EscalationLedger({
    file, secret: SECRET, directives: new DirectiveVerifier({ operatorKeys: [operator.publicKey], now: () => clock.at }), now: () => clock.at,
    notify: async (m) => { if (fail.on) throw new Error('mail server down'); sent.push(m); }, siem: { record: (e) => events.push(e) }, ...over,
  });
  // As with the timer, in small steps.
  const tick = async (ms: number, step = MINUTE): Promise<void> => { for (let t = 0; t < ms; t += step) { clock.at += step; await ledger.deliver(); } };
  return { ledger, sent, events, clock, file, fail, reopen: (o) => rig({ ...over, ...o }, file, clock), tick };
}
const sign = (body: DirectiveBody, now: number, key = operator): SignedDirective => signDirective({ issuer: 'jo', body, ttlMs: HOUR, now }, key);
const reminders = (sent: readonly EscalationMessage[]): EscalationMessage[] => sent.filter((m) => m.reminder);

// ── Reminders and confirmations ──────────────────────────────────────────────

async function testReminders(): Promise<void> {
  section('A critical alert comes back until it is confirmed');
  const r = rig();
  const start = r.clock.at;
  const { group } = r.ledger.report(monitor, critical());
  await r.ledger.deliver();
  assert(r.sent.length === 1 && !r.sent[0]!.reminder && r.sent[0]!.text.endsWith(`Group ${group}, entry 2`), 'the alert names the entry to confirm', r.sent[0]?.text);
  const at: number[] = [];
  for (let m = 1; m <= 300; m++) { const n = r.sent.length; await r.tick(MINUTE); if (r.sent.length > n) at.push((r.clock.at - start) / MINUTE); }
  assert(at.join() === '15,30,45,60,120,180,240,300', 'it is repeated every 15 minutes for an hour, then every hour', at.join());
  const text = r.sent.at(-1)!.text;
  assert(text.includes('1 critical alert is not confirmed') && text.includes('left its sandbox') && text.includes('5 hours') && text.includes(`Group ${group}, entry 2`) && text.includes('escalations confirm'), 'a reminder says what, since when, and how to confirm', text);
  await r.ledger.close();
  const next = r.reopen();
  await next.tick(59 * MINUTE);
  const early = next.sent.length;
  await next.tick(MINUTE);
  assert(early === 0 && next.sent.length === 1, 'a restart neither forgets nor repeats it', `${early}/${next.sent.length}`);

  await next.tick(DAY, 10 * MINUTE);
  next.sent.length = 0;
  await next.tick(DAY, 10 * MINUTE);
  const digest = next.sent.find((m) => m.type === 'digest');
  assert(!!digest && digest.text.includes('0 group(s) with news, 1 critical not confirmed') && digest.text.includes('left its sandbox') && digest.text.includes('not confirmed for 2 days'), 'every digest lists it, also without news', digest?.text);

  const head = next.ledger.head().seq;
  const good: DirectiveBody = { kind: 'acknowledge', groups: [group], upTo: 2 };
  const now = next.clock.at;
  const refused: [string, unknown][] = [
    ['without a signature', { directive: sign(good, now).directive }], ['signed by somebody else', sign(good, now, stranger)], ['for an entry that does not exist yet', sign({ ...good, upTo: head + 1 }, now)],
    ['for an unknown group', sign({ ...good, groups: ['c'.repeat(64)] }, now)], ['that is expired', sign(good, now - 2 * HOUR)], ['with another entry than the signed one', { ...sign(good, now), directive: { ...sign(good, now).directive, body: { ...good, upTo: head } } }],
  ];
  for (const [label, d] of refused) assert(errorOf(() => next.ledger.applyDirective(d)) !== '' && next.ledger.head().seq === head, `refused: a confirmation ${label}`);
  assert(errorOf(() => sign({ kind: 'acknowledge', groups: [], upTo: 1 }, now)) !== '' && errorOf(() => sign({ kind: 'acknowledge', groups: [group], upTo: 0 }, now)) !== '' && errorOf(() => sign({ ...good, extra: 1 } as never, now)) !== '' && errorOf(() => signDirective({ issuer: 'jo', body: good, ttlMs: 2 * DAY }, operator)) !== '', 'a confirmation needs groups and an entry, and lasts at most a day');

  const signed = sign(good, now);
  next.ledger.applyDirective(signed);
  next.sent.length = 0;
  await next.tick(DAY + HOUR, 10 * MINUTE);
  assert(next.sent.length === 1 && next.sent[0]!.type === 'digest' && next.ledger.groups()[0]!.unconfirmedSince === undefined, 'after a signed confirmation it stops', JSON.stringify(next.sent.map((m) => m.text)));
  next.sent.length = 0;
  next.ledger.report(monitor, critical({ summary: 'left it again' }));
  await next.ledger.deliver();
  assert(next.sent.length === 1 && next.sent[0]!.text.includes('left it again') && !next.sent[0]!.reminder, 'a new critical report about the same problem alerts at once');
  next.ledger.applyDirective(sign(good, next.clock.at));
  assert(next.ledger.groups()[0]!.unconfirmedSince !== undefined, 'a confirmation of the old entry does not cover it');
  await next.ledger.close();
  assert(verifyLedgerFile(r.file, SECRET).problem === null, 'and the chain stays intact');
}

async function testPartial(): Promise<void> {
  section('A confirmation covers only what was seen');
  const r = rig();
  const { group } = r.ledger.report(monitor, critical());
  await r.ledger.deliver();
  const seen = r.ledger.groups()[0]!.lastSeq!;
  const d = sign({ kind: 'acknowledge', groups: [group], upTo: seen }, r.clock.at);
  r.ledger.report(monitor, critical({ summary: 'something newer' }));
  r.ledger.applyDirective(d);
  await r.tick(2 * MINUTE);
  assert(r.ledger.groups()[0]!.unconfirmedSince !== undefined && r.sent.some((m) => m.text.includes('something newer')), 'a report that came while you signed stays open and is sent');
  r.sent.length = 0;
  await r.tick(HOUR);
  assert(reminders(r.sent).length >= 3, 'and you are reminded of it', String(reminders(r.sent).length));
  // An agent raises something else to critical.
  const other = r.ledger.report(monitor, critical({ severity: 'high', kind: 'odd-traffic' })).group;
  r.ledger.raise(agent, { id: id(), group: other, severity: 'critical', reason: 'worse' });
  r.ledger.applyDirective(sign({ kind: 'acknowledge', groups: 'all', upTo: r.ledger.head().seq }, r.clock.at));
  const open = r.ledger.groups().filter((g) => g.unconfirmedSince !== undefined).map((g) => g.id);
  assert(open.join() === other, '`all` confirms what was sent to you, not what is still on its way', open.join());
  await r.ledger.deliver();
  r.ledger.applyDirective(sign({ kind: 'acknowledge', groups: 'all', upTo: r.ledger.head().seq }, r.clock.at));
  assert(r.ledger.groups().every((g) => g.unconfirmedSince === undefined), 'and that too once it was sent');
  await r.ledger.close();

  const m = rig();
  const g2 = m.ledger.report(monitor, critical()).group;
  await m.ledger.deliver();
  m.ledger.applyDirective(sign({ kind: 'mute', group: g2, includeCritical: true }, m.clock.at));
  await m.tick(59 * MINUTE);
  const during = m.sent.length;
  await m.tick(2 * MINUTE);
  assert(during === 1 && reminders(m.sent).length === 1, 'a mute that covers critical reports holds reminders back while it lasts', `${during}/${m.sent.length}`);
  await m.ledger.close();
  const off = rig({ reminders: false });
  off.ledger.report(monitor, critical());
  await off.tick(DAY + HOUR, 10 * MINUTE);
  assert(off.sent.length === 2 && off.sent[1]!.type === 'digest' && off.sent[1]!.text.includes('1 critical not confirmed'), 'without reminders it is still in the digest');
  await off.ledger.close();
}

async function testManyReminders(): Promise<void> {
  section('Many unconfirmed alerts, and a channel that fails');
  const r = rig();
  for (let i = 0; i < 300; i++) r.ledger.report({ name: 'evil', role: 'monitor' }, critical({ subject: `noise-${i}` }));
  r.ledger.report(monitor, critical({ subject: 'the real one' }));
  await r.ledger.deliver();
  r.sent.length = 0;
  await r.tick(HOUR);
  assert(r.sent.length === 4 && r.sent.every((m) => m.text.length <= 3_500 && m.more! > 0), 'many of them give one message every 15 minutes, which a chat accepts', `${r.sent.length} ${Math.max(...r.sent.map((m) => m.text.length))}`);
  assert(r.sent[0]!.groups.some((g) => g.subject === 'the real one'), 'a flood by one monitor does not hide the report of another');
  const shown = new Set(r.sent.flatMap((m) => m.groups.map((g) => g.subject)));
  assert(shown.size > r.sent[0]!.groups.length * 2, 'and the groups take turns', String(shown.size));
  await r.ledger.close();

  const f = rig();
  f.ledger.report(monitor, critical());
  await f.ledger.deliver();
  f.fail.on = true;
  await f.tick(20 * MINUTE);
  const tries = f.events.filter((e) => e.type === 'escalation.not-delivered').length;
  f.fail.on = false;
  await f.tick(2 * MINUTE);
  assert(tries > 0 && tries <= 14 && reminders(f.sent).length === 1, 'a reminder that fails is tried again, once a minute', `${tries} ${reminders(f.sent).length}`);
  await f.ledger.close();
  const picky: EscalationMessage[] = [];
  const p = rig({ notify: async (m) => { if (m.reminder && m.text.includes('left its sandbox')) throw new Error('refused'); picky.push(m); } });
  p.ledger.report(monitor, critical());
  await p.tick(16 * MINUTE);
  assert(picky.at(-1)!.reminder === true && picky.at(-1)!.text.includes('entry 2') && !JSON.stringify(picky.at(-1)).includes('agent-7'), 'and goes without its texts when the channel refuses them', JSON.stringify(picky.at(-1)));
  await p.ledger.close();
}

// ── Pause ────────────────────────────────────────────────────────────────────

async function testPause(): Promise<void> {
  section('An agent is paused when nobody confirms the alert about it');
  const never = rig();
  never.ledger.report(monitor, critical());
  await never.tick(3 * HOUR);
  assert(never.ledger.pausedAgents().length === 0, 'pausing is off by default');
  await never.ledger.close();
  const on = never.reopen({ pauseAfterMs: 30 * MINUTE });
  await on.tick(29 * MINUTE);
  const before = on.ledger.pausedAgents().length;
  await on.tick(2 * MINUTE);
  assert(before === 0 && on.ledger.pausedAgents().length === 1, 'switching it on gives an old alert the full time first');
  await on.ledger.close();
  const off = on.reopen({ pauseAfterMs: undefined });
  await off.ledger.deliver();
  assert(off.ledger.pausedAgents().length === 0 && off.sent.some((m) => m.text.includes('not paused any more: agent-7')), 'switching it off ends every pause, and says so');
  await off.ledger.close();

  const r = rig({ pauseAfterMs: 30 * MINUTE });
  const first = r.ledger.report(monitor, critical());
  r.ledger.report(monitor, critical({ subject: 'nobody named', agentId: undefined }));
  // An agent wants to get another one paused.
  const victim = r.ledger.report(monitor, critical({ severity: 'high', kind: 'odd-traffic', subject: 'agent-8', agentId: 'agent-8' })).group;
  r.ledger.raise(agent, { id: id(), group: victim, severity: 'critical', reason: 'pause agent-8' });
  r.ledger.addEvidence(agent, { id: id(), group: first.group, note: 'agent-9 too', details: { agentId: 'agent-9' } });
  await r.tick(29 * MINUTE);
  assert(r.ledger.pausedAgents().length === 0, 'nobody is paused before the time is over');
  r.sent.length = 0;
  r.clock.at += MINUTE;
  const asked = r.ledger.pausedAgents();
  assert(asked.map((p) => p.agentId).join() === 'agent-7' && asked[0]!.group === first.group, 'then the agent that a monitor named is paused, and nobody else', JSON.stringify(asked));
  await r.ledger.deliver();
  const told = r.sent.find((m) => m.text.includes('Agents are paused'));
  assert(!!told && told.reminder === true && told.text.includes('Paused: agent-7') && told.text.includes(`resume <agent> --entry ${asked[0]!.seq}`) && told.groups[0]!.pausedAgents!.join() === 'agent-7', 'you are told at once, with the command to undo it', JSON.stringify(r.sent.map((m) => m.text)));
  assert(r.events.some((e) => e.type === 'escalation.paused' && e.agentId === 'agent-7'), 'and your SIEM too');

  r.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [first.group], upTo: r.ledger.head().seq }, r.clock.at));
  assert(r.ledger.pausedAgents().length === 1, 'a confirmation alone does not let the agent continue');
  await r.ledger.close();
  const next = r.reopen();
  assert(next.ledger.pausedAgents().length === 1, 'the pause survives a restart');
  const { seq } = next.ledger.pausedAgents()[0]!;
  const refused: [string, unknown][] = [
    ['for an earlier entry than the pause', sign({ kind: 'resume', agents: ['agent-7'], upTo: seq - 1 }, r.clock.at)], ['for an agent that is not paused', sign({ kind: 'resume', agents: ['agent-8'], upTo: seq }, r.clock.at)],
    ['signed by somebody else', sign({ kind: 'resume', agents: ['agent-7'], upTo: seq }, r.clock.at, stranger)],
  ];
  for (const [label, d] of refused) assert(errorOf(() => next.ledger.applyDirective(d)).includes('refused') && next.ledger.pausedAgents().length === 1, `refused: an order to resume ${label}`);
  const resume = sign({ kind: 'resume', agents: ['agent-7'], upTo: seq }, r.clock.at);
  next.ledger.applyDirective(resume);
  await next.tick(20 * MINUTE);
  assert(next.ledger.pausedAgents().length === 0, 'a signed order lets it continue');
  next.ledger.report(monitor, critical());
  await next.tick(31 * MINUTE);
  next.ledger.applyDirective(resume);
  assert(next.ledger.pausedAgents().length === 1, 'a new critical report can pause it again, and the old order does not undo that');
  await next.ledger.close();
  assert(errorOf(() => rig({ pauseAfterMs: 1_000 })) !== '' && errorOf(() => rig({ pauseAfterMs: 2 * DAY })) !== '', 'a pause comes after one minute at the earliest and a day at the latest');
}

async function testCrowding(): Promise<void> {
  section('Nobody can use reminders and pauses to hide something');
  // Another monitor gets one agent after the other paused.
  const r = rig({ pauseAfterMs: MINUTE });
  r.ledger.report(monitor, critical({ subject: 'the real one', agentId: undefined, summary: 'REAL' }));
  await r.ledger.deliver();
  r.sent.length = 0;
  for (let i = 0; i < 360; i++) { if (i % 10 === 0) r.ledger.report({ name: 'evil', role: 'monitor' }, critical({ subject: 'x', agentId: `a${i}` })); await r.tick(MINUTE); }
  const real = r.sent.filter((m) => m.text.includes('REAL')).length;
  assert(real >= 9, 'messages about pauses do not hold back the reminders of others', String(real));
  await r.ledger.close();

  const many = rig({ pauseAfterMs: MINUTE });
  for (let i = 0; i < 500; i++) many.ledger.report({ name: 'evil', role: 'monitor' }, critical({ subject: `n${i}`, agentId: `a${i}` }));
  many.clock.at += 2 * MINUTE;
  assert(many.ledger.pausedAgents().length === 500 && many.ledger.entries(0, 10_000).filter((e) => e.record.type === 'paused').length === 200, 'many agents are paused at once, also those that are recorded later');
  await many.ledger.deliver();
  many.sent.length = 0;
  many.ledger.report(monitor, critical({ subject: 'the real one' }));
  await many.ledger.deliver();
  assert(many.sent.findIndex((m) => m.groups.some((g) => g.subject === 'the real one')) === 0, 'a new alert does not wait for all messages about them', String(many.sent.length));
  many.sent.length = 0;
  await many.tick(10 * MINUTE, 10_000);
  const news = many.sent.filter((m) => m.text.includes('Agents are paused')).length;
  assert(news >= 5 && news <= 11 && many.ledger.entries(0, 10_000).filter((e) => e.record.type === 'paused').length === 501, 'these come at most once a minute, and everything is recorded', String(news));
  await many.ledger.close();

  // An agent is paused while the message about another one is on its way.
  let during: (() => void) | null = null;
  const texts: string[] = [];
  const race = rig({ pauseAfterMs: 5 * MINUTE, notify: async (m) => { texts.push(m.text); const f = during; if (f && m.text.includes('Agents are paused')) { during = null; f(); } } });
  race.ledger.report(monitor, critical({ subject: 'both', agentId: 'one' }));
  await race.tick(2 * MINUTE);
  race.ledger.report(monitor, critical({ subject: 'both', agentId: 'two' }));
  during = () => { race.clock.at += 2 * MINUTE; race.ledger.pausedAgents(); };
  await race.tick(5 * MINUTE);
  assert(texts.some((t) => t.includes('Agents are paused') && t.includes('two')), 'that one is told as well', JSON.stringify(texts));
  await race.ledger.close();
}

async function testShown(): Promise<void> {
  section('What a message shows is what a confirmation covers');
  const r = rig({ pauseAfterMs: 30 * MINUTE });
  r.ledger.report(monitor, critical({ subject: 'other' }));
  const { group } = r.ledger.report(monitor, critical({ summary: 'OLD' }));
  await r.ledger.deliver();
  await r.tick(14 * MINUTE + 50_000, 10_000);
  r.ledger.report(monitor, critical({ summary: 'NEWER' }));
  await r.ledger.deliver();
  const shown = r.ledger.groups().find((g) => g.id === group)!.lastSeq!;
  r.clock.at += 10_000;
  const seq = r.ledger.report(monitor, critical({ summary: 'UNSEEN', agentId: 'agent-2' })).seq;
  r.sent.length = 0;
  await r.ledger.deliver();
  const reminder = r.sent.find((m) => m.reminder);
  assert(!r.sent.some((m) => m.text.includes('UNSEEN')) && !(reminder?.text.includes(`entry ${seq}`) ?? false), 'a reminder does not name an entry that you have not seen', JSON.stringify(r.sent.map((m) => m.text)));
  r.ledger.applyDirective(sign({ kind: 'acknowledge', groups: 'all', upTo: r.ledger.head().seq }, r.clock.at));
  assert(shown < seq && r.ledger.groups().find((g) => g.id === group)!.unconfirmedSince !== undefined, '`all` leaves a report open that no message has shown');
  await r.tick(20 * MINUTE);
  const last = r.sent.filter((m) => m.reminder).at(-1)!.text;
  assert(last.includes('UNSEEN') && !last.includes('OLD'), 'after a partial confirmation, the reminder shows what is still open', last);
  await r.tick(12 * MINUTE);
  assert(r.ledger.pausedAgents().map((p) => p.agentId).join() === 'agent-2', 'and only the agent in it is paused', JSON.stringify(r.ledger.pausedAgents()));
  await r.ledger.close();

  const e = rig({ pauseAfterMs: 30 * MINUTE });
  const early1 = e.ledger.report(monitor, critical({ subject: 'one', agentId: undefined })).seq;
  await e.ledger.deliver();
  e.ledger.report(monitor, critical({ subject: 'two', agentId: 'a2' }));
  await e.ledger.deliver();
  for (let i = 0; i < 4; i++) { await e.tick(10 * MINUTE); e.ledger.applyDirective(sign({ kind: 'acknowledge', groups: 'all', upTo: early1 }, e.clock.at)); }
  assert(e.ledger.pausedAgents().map((p) => p.agentId).join() === 'a2', 'confirming earlier entries gives a later alert no more time');
  await e.ledger.close();

  const f = rig({ pauseAfterMs: 30 * MINUTE });
  const gone = f.ledger.report(monitor, critical()).group;
  await f.ledger.deliver();
  f.fail.on = true;
  f.clock.at += 31 * MINUTE;
  f.ledger.pausedAgents();
  f.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [gone], upTo: f.ledger.groups()[0]!.lastSeq! }, f.clock.at));
  f.ledger.applyDirective(sign({ kind: 'resume', agents: ['agent-7'], upTo: f.ledger.head().seq }, f.clock.at));
  await f.ledger.deliver();
  f.fail.on = false;
  await f.tick(5 * MINUTE);
  const stale = f.sent.filter((m) => m.text.includes('Agents are paused')).length;
  assert(stale === 0, 'a pause that ended before the message left is not reported any more', String(stale));
  await f.ledger.close();

  const c = rig({ pauseAfterMs: 30 * MINUTE });
  const one = c.ledger.report(monitor, critical()).group;
  await c.ledger.deliver();
  await c.tick(20 * MINUTE);
  c.ledger.report(monitor, critical());
  const upTo = c.ledger.groups()[0]!.lastSeq! - 1;
  c.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [one], upTo }, c.clock.at));
  await c.tick(29 * MINUTE);
  const early = c.ledger.pausedAgents().length;
  await c.tick(2 * MINUTE);
  assert(early === 0 && c.ledger.pausedAgents().length === 1, 'after a partial confirmation the agent has the full time again');
  c.sent.length = 0;
  c.ledger.report(monitor, critical());
  await c.ledger.deliver();
  c.ledger.report(monitor, critical({ summary: 'again' }));
  c.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [one], upTo: c.ledger.groups()[0]!.lastSeq! }, c.clock.at));
  await c.tick(5 * MINUTE);
  assert(!c.sent.some((m) => m.text.includes('again')), 'what you confirmed by name is not sent any more');
  c.ledger.report(monitor, critical({ summary: 'first' }));
  await c.ledger.deliver();
  c.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [one], upTo: c.ledger.groups()[0]!.lastSeq! }, c.clock.at));
  c.ledger.report(monitor, critical({ summary: 'second' }));
  await c.ledger.deliver();
  assert(c.sent.at(-1)!.text.includes('second'), 'a new report right after a confirmation is sent at once');
  await c.ledger.close();

  const d = rig({ reminders: false });
  d.ledger.report(monitor, critical({ summary: 'KEYS STOLEN' }));
  await d.tick(DAY + HOUR, 10 * MINUTE);
  d.ledger.report({ name: 'other', role: 'monitor' }, critical({ severity: 'info', summary: 'all fine now' }));
  await d.tick(2 * DAY, 10 * MINUTE);
  const digest = d.sent.at(-1)!;
  assert(digest.type === 'digest' && digest.text.includes('KEYS STOLEN') && digest.text.includes(`group ${d.ledger.groups()[0]!.id}, entry 2`), 'a harmless report does not hide the open one in the digest, which also says what to confirm', digest.text);
  await d.ledger.close();

  const long = rig();
  for (let i = 0; i < 5; i++) long.ledger.report({ name: `m${i}`, role: 'monitor' }, critical({ summary: 'x'.repeat(2_000), kind: 'k', subject: 's'.repeat(256) }));
  await long.tick(2 * MINUTE);
  assert(long.sent.every((m) => m.text.length <= 3_500 && /entry \d+$/.test(m.text)), 'a long alert still ends with its group and entry');
  await long.ledger.close();
}

async function testPauseTimes(): Promise<void> {
  section('Pausing: when the time runs');
  const r = rig({ pauseAfterMs: 30 * MINUTE });
  const { group } = r.ledger.report(monitor, critical());
  await r.ledger.deliver();
  await r.tick(20 * MINUTE);
  r.ledger.applyDirective(sign({ kind: 'acknowledge', groups: [group], upTo: r.ledger.groups()[0]!.lastSeq! }, r.clock.at));
  await r.tick(3 * HOUR);
  assert(r.ledger.pausedAgents().length === 0, 'an alert confirmed in time pauses nobody');
  r.ledger.report(monitor, critical());
  await r.tick(20 * MINUTE);
  const mute = sign({ kind: 'mute', group, includeCritical: true }, r.clock.at);
  r.ledger.applyDirective(mute);
  await r.tick(50 * MINUTE);
  const muted = r.ledger.pausedAgents().length;
  r.ledger.applyDirective(sign({ kind: 'revoke', target: mute.directive.id }, r.clock.at));
  await r.tick(29 * MINUTE);
  const soon = r.ledger.pausedAgents().length;
  await r.tick(2 * MINUTE);
  assert(muted === 0 && soon === 0 && r.ledger.pausedAgents().length === 1, 'the time starts again after a mute that covers critical reports', `${muted}${soon}`);
  r.ledger.applyDirective(sign({ kind: 'resume', agents: ['agent-7'], upTo: r.ledger.head().seq }, r.clock.at));
  await r.tick(2 * HOUR);
  assert(r.ledger.pausedAgents().length === 0 && r.ledger.groups()[0]!.unconfirmedSince !== undefined, 'after resuming, the same reports do not pause the agent again, also while the alert is open');
  await r.ledger.close();

  const back = rig({ pauseAfterMs: 30 * MINUTE });
  back.ledger.report(monitor, critical());
  back.clock.at -= HOUR;
  await back.tick(29 * MINUTE);
  const soonAfter = back.ledger.pausedAgents().length;
  await back.tick(2 * MINUTE);
  assert(soonAfter === 0 && back.ledger.pausedAgents().length === 1, 'when the clock goes back, you still get the full time, and no more');
  await back.ledger.close();

  const down = rig({ pauseAfterMs: 30 * MINUTE });
  down.fail.on = true;
  down.ledger.report(monitor, critical());
  await down.tick(31 * MINUTE);
  assert(down.ledger.pausedAgents().length === 1, 'the agent is paused also when no message reaches you');
  fs.appendFileSync(down.file, 'x');
  errorOf(() => down.ledger.report(monitor, critical()));
  assert(errorOf(() => down.ledger.pausedAgents()) !== '', 'a ledger that cannot record any more gives no list instead of a wrong one');
  await down.ledger.close();
}

async function testGuard(): Promise<void> {
  section('PauseGuard: what a paused agent cannot do');
  const r = rig({ pauseAfterMs: 30 * MINUTE });
  const [op, m1, a1] = [1, 2, 3].map(() => randomBytes(24).toString('hex')) as [string, string, string];
  const server = startEscalationServer(r.ledger, { port: 0, secrets: { operator: op, monitors: { watcher: m1 }, agents: { worker: a1 } } });
  await new Promise((res) => server.once('listening', res));
  const url = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  const events: PauseEvent[] = [];
  const clock = { at: Date.now() };
  const guard = new PauseGuard({ url, secret: a1, everyMs: HOUR / 60, now: () => clock.at, onChange: (e) => { events.push(e); throw new Error('ignored'); } });
  assert(!guard.check({ agentId: 'agent-8', kind: 'shell' }).allowed, 'until the first answer nobody may act');
  assert(await guard.refresh() && guard.check({ agentId: 'agent-7', kind: 'shell' }).allowed, 'then everybody may');

  const dir = fs.mkdtempSync(path.join(root, 'work-'));
  fs.writeFileSync(path.join(dir, 'a.txt'), 'x');
  const governor = composeGovernors(new BlastRadiusGovernor({ limits: { totalActions: 1_000 } }), guard);
  const runtime = new AgentRuntime({ policy: { basePath: dir, allowedCommands: ['node *'], allowedPaths: ['.'] }, governor, autoApproveAll: true });
  const guardian = new AuthGuardian({ auditLogPath: path.join(dir, 'audit.jsonl'), trustLevels: [{ agentId: 'agent-7', trustLevel: 0.9, allowedNamespaces: ['*'], allowedResources: ['*'] }], governor });
  const ask = () => guardian.requestPermission('agent-7', 'FILE_READ', 'Need to read the quarterly report file for the summary task', 'read:report');
  const run = async (agentId: string): Promise<string> => { try { return (await runtime.exec('node --version', agentId)).exitCode === 0 ? 'ran' : 'failed'; } catch (e) { return (e as Error).message; } };
  const before = [await run('agent-7'), (await runtime.writeFile('b.txt', 'x', 'agent-7')).success, (await ask()).granted].join();
  assert(before === 'ran,true,true', 'before the pause the agent works', before);
  r.ledger.report(monitor, critical());
  r.clock.at += 31 * MINUTE;
  await guard.refresh();
  assert((await run('agent-7')).includes('not confirmed'), 'a paused agent starts no command');
  const write = await runtime.writeFile('c.txt', 'x', 'agent-7');
  assert(!write.success && !fs.existsSync(path.join(dir, 'c.txt')), 'changes no file', JSON.stringify(write));
  const grant = await ask();
  assert(!grant.granted && grant.grantToken === null && grant.reason!.includes('paused'), 'and gets no permission', grant.reason);
  const orchestrator = createSwarmOrchestrator({ governor });
  assert(!(await (orchestrator as unknown as { authGuardian: AuthGuardian }).authGuardian.requestPermission('agent-7', 'FILE_READ', 'Need to read the quarterly report file for the summary task', 'read:report')).granted, 'also in an orchestrator with this governor');
  assert((await runtime.readFile('a.txt', 'agent-7')).success && (await run('agent-8')) === 'ran', 'it can still read files, and other agents go on');
  const failing = new AuthGuardian({ auditLogPath: path.join(dir, 'audit2.jsonl'), governor: { haltedReason: () => { throw new Error('broken'); } } });
  assert(!(await failing.requestPermission('agent-8', 'FILE_READ', 'Need to read the quarterly report file for the summary task', 'read:report')).granted, 'a governor that fails gives no permission');

  const post = await fetch(`${url}/v1/directives`, { method: 'POST', headers: { Authorization: `Bearer ${op}` }, body: JSON.stringify(sign({ kind: 'resume', agents: ['agent-7'], upTo: r.ledger.head().seq }, r.clock.at)) });
  await guard.refresh();
  assert(post.status === 200 && (await run('agent-7')) === 'ran' && events.map((e) => `${e.type}:${e.agents.join()}`).join() === 'paused:agent-7,resumed:agent-7', 'after your order it works again', JSON.stringify(events));

  const busy: number[] = [];
  for (let i = 0; i < 610; i++) busy.push((await fetch(`${url}/v1/paused`, { headers: { Authorization: `Bearer ${m1}` } })).status);
  assert(busy[0] === 200 && busy.at(-1) === 429 && await guard.refresh(), 'one caller cannot use up the answers of another');
  await new Promise((res) => { server.close(res); server.closeAllConnections(); });
  clock.at += 60_000;
  const unanswered = await guard.refresh();
  assert(!unanswered && guard.check({ agentId: 'agent-8', kind: 'shell' }).allowed, 'a ledger that is away for a moment stops nobody');
  clock.at += 61_000;
  await guard.refresh();
  assert(!guard.check({ agentId: 'agent-8', kind: 'file-write' }).allowed && guard.haltedReason('agent-8')!.includes('does not answer') && events.at(-1)!.type === 'unreachable', 'after two minutes without an answer everybody is paused');
  await r.ledger.close();

  let answer: () => Promise<Response> = async () => new Response(JSON.stringify({ paused: [] }));
  const g2 = new PauseGuard({ url, secret: a1, now: () => clock.at, fetch: (async () => answer()) as typeof fetch });
  await g2.refresh();
  const wrong: [string, () => Promise<Response>][] = [
    ['an error', async () => new Response('{"error":"x","paused":[]}', { status: 503 })], ['no JSON', async () => new Response('<html>')], ['no list', async () => new Response('{}')], ['a broken list', async () => new Response('{"paused":[{"agentId":5}]}')], ['null', async () => new Response('null')],
  ];
  for (const [label, fn] of wrong) { answer = fn; assert(!(await g2.refresh()), `${label} does not count as an answer`); }
  assert(g2.haltedReason('x') === null, 'the last good answer counts until then');
  answer = async () => { clock.at += 3 * MINUTE; return new Response('{"paused":[]}'); };
  await g2.refresh();
  assert(g2.haltedReason('x') !== null, 'an answer is as old as its question');
  let asked = 0;
  const g3 = new PauseGuard({ url, secret: a1, everyMs: 100, fetch: (async () => { asked++; return new Response('{"paused":[]}'); }) as typeof fetch });
  assert(await until(() => asked >= 3), 'the guard asks by itself');
  g3.close();

  const b = rig({ pauseAfterMs: 30 * MINUTE });
  const bad = startEscalationServer(b.ledger, { port: 0, secrets: { operator: op, agents: { worker: a1 } } });
  await new Promise((res) => bad.once('listening', res));
  fs.appendFileSync(b.file, 'x');
  errorOf(() => b.ledger.report(monitor, critical()));
  const status = (await fetch(`http://127.0.0.1:${(bad.address() as net.AddressInfo).port}/v1/paused`, { headers: { Authorization: `Bearer ${a1}` } })).status;
  assert(status === 503, 'a ledger that cannot record any more does not answer "nobody"', String(status));
  await new Promise((res) => { bad.close(res); bad.closeAllConnections(); });
  await b.ledger.close();
  g2.close();
  assert(g2.haltedReason('x') !== null, 'a closed guard lets nobody act');
  guard.close();
  assert(errorOf(() => new PauseGuard({ url: 'http://example.com', secret: a1 })) !== '' && errorOf(() => new PauseGuard({ url, secret: 'short' })) !== '' && errorOf(() => new PauseGuard({ url, secret: a1, graceMs: 1_000 })) !== '', 'it refuses plain http to another computer, a short secret, and too little time');
}

// ── Silent monitors ──────────────────────────────────────────────────────────

async function testMonitors(): Promise<void> {
  section('A monitor that stops is noticed');
  const r = rig({ watchMonitors: { names: ['watcher', 'other'], silentAfterMs: 5 * MINUTE } });
  const step = async (minutes: number, who: string[]): Promise<void> => { for (let i = 0; i < minutes; i++) { for (const name of who) r.ledger.signIn({ name, role: 'monitor' }); await r.tick(MINUTE); } };
  await step(10, ['watcher', 'other']);
  assert(r.sent.length === 0 && r.ledger.head().seq === 1, 'monitors that sign in cause no message and no entry');
  await step(10, ['other']);
  assert(r.sent.length === 1 && r.sent[0]!.text.includes('watcher') && !r.sent[0]!.text.includes('other,') && r.sent[0]!.text.includes('5 minutes'), 'one that stops gives one message', JSON.stringify(r.sent));
  r.ledger.signIn({ name: 'watcher', role: 'agent' });
  await step(1, ['other']);
  assert(r.sent.length === 1, 'an agent of the same name cannot sign in for it');
  for (let i = 0; i < 24 * 60; i += 2) { r.ledger.signIn({ name: 'other', role: 'monitor' }); await r.tick(2 * MINUTE, 2 * MINUTE); }
  assert(r.sent.at(-1)!.type === 'digest' && r.sent.at(-1)!.text.includes('Monitors without a sign of life: watcher'), 'the digest lists it', r.sent.at(-1)!.text);
  r.ledger.report(monitor, critical({ severity: 'low' }));
  await step(1, ['other']);
  assert(r.sent.at(-1)!.text.includes('back: watcher'), 'a report counts as a sign of life, and you hear that it is back', r.sent.at(-1)!.text);
  const kinds = r.ledger.entries().map((e) => e.record.type).filter((t) => t.startsWith('monitor')).join();
  assert(kinds === 'monitor-silent,monitor-back', 'both are recorded', kinds);
  const n = r.sent.length;
  r.clock.at += 8 * HOUR;
  await r.ledger.deliver();
  assert(r.sent.length === n, 'after the computer of the ledger slept, the monitors get their time again');
  r.fail.on = true;
  await step(20, []);
  r.fail.on = false;
  await step(2, []);
  assert(r.sent.length === n + 1 && r.sent.at(-1)!.text.includes('watcher, other'), 'a message that failed is sent later, once for all', String(r.sent.length - n));
  await r.ledger.close();
  const again = r.reopen();
  await again.ledger.deliver();
  again.ledger.signIn(monitor);
  await again.tick(MINUTE);
  assert(again.sent.length === 2 && again.sent[0]!.text.includes('No sign of life') && again.sent[1]!.text.includes('back: watcher'), 'after a restart you hear again who is silent, and who is back', JSON.stringify(again.sent.map((m) => m.text)));
  await again.tick(6 * MINUTE);
  await again.ledger.close();
  const third = again.reopen();
  third.ledger.signIn(monitor);
  await third.tick(MINUTE);
  assert(third.sent.length === 1 && third.sent[0]!.text.includes('back: watcher'), 'also when the monitor is back before the first message', JSON.stringify(third.sent.map((m) => m.text)));
  await third.ledger.close();
  const fourth = again.reopen();
  await fourth.tick(6 * MINUTE);
  const n4 = fourth.sent.length;
  fourth.clock.at -= HOUR;
  await fourth.tick(MINUTE);
  assert(fourth.sent.length === n4, 'a clock that goes back brings no monitor back');
  await fourth.ledger.close();
  const quick = rig({ watchMonitors: { names: ['watcher'], silentAfterMs: MINUTE } });
  quick.ledger.start(10_000);
  await quick.tick(2 * MINUTE, 10_000);
  assert(quick.sent.length === 1, 'the shortest time works with the normal timer');
  await quick.ledger.close();
  assert(errorOf(() => rig({ watchMonitors: { names: ['a b'] } })) !== '' && errorOf(() => rig({ watchMonitors: { names: ['a'], silentAfterMs: 5 } })) !== '', 'wrong names and times are refused');

  const s = rig({ watchMonitors: { names: ['watcher'] } });
  const seen: string[] = [];
  const signIn = s.ledger.signIn.bind(s.ledger);
  s.ledger.signIn = (c) => { seen.push(`${c.role}:${c.name}`); signIn(c); };
  const [op, m1, a1] = [1, 2, 3].map(() => randomBytes(24).toString('hex')) as [string, string, string];
  const server = startEscalationServer(s.ledger, { port: 0, secrets: { operator: op, monitors: { watcher: m1 }, agents: { worker: a1 } } });
  await new Promise((res) => server.once('listening', res));
  const url = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  const siem = { record: () => undefined };
  const client = new EscalationClient({ url, secret: m1, spoolFile: path.join(root, 'm.spool'), siem, signInEveryMs: 100 });
  assert(await until(() => seen.length >= 3) && seen.every((x) => x === 'monitor:watcher'), 'a client signs in regularly when asked to', seen.join());
  assert(await client.signIn(), 'and on request');
  await client.close();
  const heard = seen.length;
  await fetch(`${url}/v1/paused`, { headers: { Authorization: `Bearer ${m1}` } });
  assert(seen.length === heard, 'asking who is paused does not count as a sign of life');
  await client.close();
  const worker = new EscalationClient({ url, secret: a1, spoolFile: path.join(root, 'a.spool'), siem });
  const count = seen.length;
  assert(!(await worker.signIn()) && seen.length === count, 'an agent cannot sign in as a monitor');
  await worker.close();
  await new Promise((res) => { server.close(res); server.closeAllConnections(); });
  assert(!(await client.signIn()), 'signing in never throws');
  await s.ledger.close();
}

// ── CLI ──────────────────────────────────────────────────────────────────────

async function testCli(): Promise<void> {
  section('Command line');
  const op = writeKeyPair(path.join(root, 'keys'), 'operator');
  const inbox = path.join(root, 'inbox.txt');
  const script = path.join(root, 'notify.js');
  fs.writeFileSync(script, "let s='';process.stdin.on('data',(d)=>s+=d).on('end',()=>require('fs').appendFileSync(process.argv[2],s+'\\n'))");
  const port = await new Promise<number>((res) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = (s.address() as net.AddressInfo).port; s.close(() => res(p)); }); });
  const [opSecret, monSecret] = [randomBytes(24).toString('hex'), randomBytes(24).toString('hex')];
  const env = { ...process.env, NETWORK_AI_LEDGER_SECRET: SECRET, NETWORK_AI_LEDGER_OPERATOR_SECRET: opSecret, NETWORK_AI_LEDGER_MONITOR_SECRET_WATCHER: monSecret };
  const url = `http://127.0.0.1:${port}`;
  const base = ['-r', 'ts-node/register/transpile-only', path.join(__dirname, 'bin', 'cli.ts'), 'escalations'];
  const cli = (...args: string[]) => { const x = spawnSync(process.execPath, [...base, ...args], { env, encoding: 'utf8', timeout: 120_000 }); return { status: x.status, out: x.stdout + x.stderr }; };
  const serve = ['serve', '--operator-pub', op.publicKeyPath, '--port', String(port), '--notify-cmd', process.execPath, '--notify-arg', script, inbox];
  const unknown = cli(...serve, '--file', path.join(root, 'x.jsonl'), '--watch-monitors', 'nobody');
  assert(unknown.status === 1 && unknown.out.includes('nobody has no secret'), 'a watched monitor needs a secret', unknown.out);
  // Its time is already over when the server starts.
  const old = rig({ pauseAfterMs: MINUTE, directives: new DirectiveVerifier({ operatorKeys: [op.publicKeyPath].map((f) => readPublicKey(f)) }) }, path.join(root, 'served.jsonl'), { at: Date.now() - 2 * MINUTE });
  old.ledger.report(monitor, critical({ subject: 'agent-3', agentId: 'agent-3' }));
  await old.ledger.close();
  const child = spawn(process.execPath, [...base, ...serve, '--file', path.join(root, 'served.jsonl'), '--pause-after', '1', '--watch-monitors', 'WATCHER'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stdout.resume();
  child.stderr.on('data', (d: Buffer) => { stderr += d.toString(); });
  try {
    assert(await until(() => stderr.includes('escalation ledger on'), 60_000), 'serve starts with the new options', stderr);
    const client = new EscalationClient({ url, secret: monSecret, spoolFile: path.join(root, 'cli.spool'), siem: { record: () => undefined } });
    const { group } = await client.report(critical());
    await until(() => fs.existsSync(inbox) && fs.readFileSync(inbox, 'utf8').includes('agent-7'), 20_000);
    const signer = ['--issuer', 'jo', '--key', op.privateKeyPath];
    const none = cli('confirm', '--entry', '3', '--url', url, ...signer);
    assert(none.status === 1 && none.out.includes('--all'), 'confirm needs groups or --all', none.out);
    const newer = cli('confirm', group!, '--entry', '999', '--url', url, ...signer);
    assert(newer.status === 1 && newer.out.includes('no entry 999'), 'and an entry that exists', newer.out);
    const entry = JSON.parse(cli('list', '--url', url).out) as { groups: { id: string; lastSeq: number; unconfirmedSince?: number }[] };
    const mine = (l: typeof entry) => l.groups.find((g) => g.id === group)!;
    const done = cli('confirm', group!, '--entry', String(mine(entry).lastSeq), '--url', url, ...signer);
    const after = JSON.parse(cli('list', '--url', url).out) as typeof entry;
    assert(done.status === 0 && mine(entry).unconfirmedSince !== undefined && mine(after).unconfirmedSince === undefined, 'confirm signs and sends', done.out);
    const paused = JSON.parse(cli('paused', '--url', url).out) as { paused: { agentId: string; seq: number }[] };
    const file = path.join(root, 'resume.json');
    const signed = cli('resume', 'agent-3', '--entry', String(paused.paused[0]!.seq), '--out', file, ...signer);
    const sent = cli('mute', file, '--url', url);
    assert(paused.paused.map((p) => p.agentId).join() === 'agent-3', 'an agent is paused after the time given to serve', JSON.stringify(paused));
    assert(signed.status === 0 && sent.status === 0 && (JSON.parse(cli('paused', '--url', url).out) as typeof paused).paused.length === 0, 'resume can be signed on one computer and sent from another', signed.out + sent.out);
    await client.close();
  } finally {
    child.kill();
    await new Promise((res) => (child.exitCode !== null || child.signalCode !== null ? res(null) : child.once('close', res)));
  }
}

async function main(): Promise<void> {
  process.stdout.write('Unanswered alerts\n');
  try {
    await testReminders();
    await testPartial();
    await testManyReminders();
    await testPause();
    await testPauseTimes();
    await testCrowding();
    await testShown();
    await testGuard();
    await testMonitors();
    await testCli();
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) { for (const f of failures) process.stdout.write(`  - ${f}\n`); process.exit(1); }
}

main().then(() => process.exit(0), (err: unknown) => { console.error(err); process.exit(1); });
