/**
 * threat-intel.ts — weekly threat-intelligence sweep (Phase 13.14).
 *
 *   npx ts-node threat-intel.ts [report.md]
 *
 * Checks every package in package-lock.json (and network-ai itself) against
 * OSV (which carries GitHub Security Advisories for npm), and scans the CISA
 * Known Exploited Vulnerabilities catalogue for recent additions that touch
 * the runtime, sandbox or AI-agent stack Network-AI sits in. Writes a Markdown
 * report and, under GitHub Actions, sets the `findings` and `fingerprint` step
 * outputs so the workflow can open or update one tracking issue.
 *
 * Dev tooling only: excluded from the build and not published.
 */

import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

/** One installed package version. */
export interface LockedPackage { name: string; version: string }

/** A known vulnerability affecting an installed package. */
export interface DependencyFinding { name: string; version: string; ids: string[] }

/** A CISA KEV catalogue entry (fields used here). */
export interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName?: string;
  shortDescription?: string;
  dateAdded: string;
  knownRansomwareCampaignUse?: string;
}

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const KEV_FEED = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NAME_RE = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;
const VERSION_RE = /^[0-9][\w.+-]*$/;

/** Terms that tie a KEV entry to the stack Network-AI runs on or governs. */
export const KEV_RELEVANCE = /node\.?js|\bv8\b|openssl|chromium|langchain|model context protocol|\bmcp\b|openai|anthropic|ollama|\bllm\b|\bai agent|copilot|github|gvisor|\brunc\b|containerd|docker|kubernetes|firecracker|linux kernel/i;

/** The package manager is written in lower case; `NPM` is also a part of unrelated products. */
const NPM = /\bnpm\b/;

/**
 * KEV entries somebody has looked at, with the outcome. They are listed in the
 * report but no longer open. Add one only when the work is finished.
 */
export const HANDLED_KEV: Readonly<Record<string, string>> = {
  'CVE-2026-52910': 'Fixed in 8.0.1: sandbox seccomp profiles refuse the call, and `reuseport-bpf-blocked` checks it.',
  'CVE-2024-3157': 'No browser is shipped. The `BrowserAgentAdapter` documentation asks for a current one.',
};

/**
 * Collect the distinct package versions from a lockfile (v2/v3 `packages` map).
 * Ignores the root entry, links and anything that does not look like an npm
 * name and version.
 */
export function parseLockfile(lock: unknown): LockedPackage[] {
  const packages = (lock as { packages?: Record<string, { version?: unknown; link?: unknown }> } | null)?.packages;
  if (!packages || typeof packages !== 'object') return [];
  const seen = new Map<string, LockedPackage>();
  for (const [key, meta] of Object.entries(packages)) {
    const at = key.lastIndexOf('node_modules/');
    if (at < 0 || !meta || meta.link === true || typeof meta.version !== 'string') continue;
    const name = key.slice(at + 'node_modules/'.length);
    if (!NAME_RE.test(name) || !VERSION_RE.test(meta.version)) continue;
    seen.set(`${name}@${meta.version}`, { name, version: meta.version });
  }
  return [...seen.values()].sort((a, b) => (a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name)));
}

/** KEV entries added within `days` of `now` that match {@link KEV_RELEVANCE}. */
export function relevantKev(entries: unknown, now: Date, days: number): KevEntry[] {
  if (!Array.isArray(entries)) return [];
  const cutoff = now.getTime() - days * 86_400_000;
  return entries.filter((e): e is KevEntry => {
    if (!e || typeof e !== 'object') return false;
    const k = e as Partial<KevEntry>;
    if (typeof k.cveID !== 'string' || typeof k.dateAdded !== 'string') return false;
    const added = Date.parse(k.dateAdded);
    if (!Number.isFinite(added) || added < cutoff || added > now.getTime() + 86_400_000) return false;
    const text = [k.vendorProject, k.product, k.vulnerabilityName, k.shortDescription].filter((s) => typeof s === 'string').join(' ');
    return KEV_RELEVANCE.test(text) || NPM.test(text);
  });
}

/** Split KEV entries into those still open and those in {@link HANDLED_KEV}. */
export function splitHandled(kev: KevEntry[], handled: Readonly<Record<string, string>> = HANDLED_KEV): { open: KevEntry[]; done: KevEntry[] } {
  const isDone = (k: KevEntry): boolean => Object.prototype.hasOwnProperty.call(handled, k.cveID);
  return { open: kev.filter((k) => !isDone(k)), done: kev.filter(isDone) };
}

/** Stable fingerprint of a finding set, so an unchanged week does not re-notify. */
export function fingerprint(deps: DependencyFinding[], kev: KevEntry[]): string {
  const ids = [...deps.flatMap((d) => d.ids.map((id) => `${d.name}@${d.version}:${id}`)), ...kev.map((k) => k.cveID)].sort();
  return createHash('sha256').update(ids.join('\n')).digest('hex').slice(0, 16);
}

function cell(s: string): string {
  return s.replace(/[|\r\n]/g, ' ').replace(/[<>]/g, '').slice(0, 200);
}

/** Render the Markdown report. `done` are entries that need nothing more. */
export function renderReport(deps: DependencyFinding[], kev: KevEntry[], days: number, now: Date, done: KevEntry[] = []): string {
  const lines = [
    `# Threat intelligence sweep — ${now.toISOString().slice(0, 10)}`,
    '',
    `<!-- fingerprint:${fingerprint(deps, kev)} -->`,
    '',
    '## Dependencies with known vulnerabilities (OSV / GitHub advisories)',
    '',
  ];
  if (deps.length === 0) lines.push('None.');
  else {
    lines.push('| Package | Version | Advisories |', '|---|---|---|');
    for (const d of deps) lines.push(`| ${cell(d.name)} | ${cell(d.version)} | ${d.ids.map((id) => `[${cell(id)}](https://osv.dev/vulnerability/${encodeURIComponent(id)})`).join(', ')} |`);
  }
  lines.push('', `## Newly exploited in the wild (CISA KEV, last ${days} days, relevant to the agent stack)`, '');
  if (kev.length === 0) lines.push('None.');
  else {
    lines.push('| CVE | Vendor / product | Added | Ransomware | Summary |', '|---|---|---|---|---|');
    for (const k of kev) lines.push(`| [${cell(k.cveID)}](https://nvd.nist.gov/vuln/detail/${encodeURIComponent(k.cveID)}) | ${cell(`${k.vendorProject} ${k.product}`)} | ${cell(k.dateAdded)} | ${cell(k.knownRansomwareCampaignUse ?? '')} | ${cell(k.vulnerabilityName ?? '')} |`);
  }
  if (done.length > 0) {
    lines.push('', '## Already handled', '');
    for (const k of done) lines.push(`- ${cell(k.cveID)} (${cell(`${k.vendorProject} ${k.product}`)}): ${cell(HANDLED_KEV[k.cveID] ?? '')}`);
  }
  lines.push('', '## What to do', '',
    '- Dependency advisories: upgrade or pin, then run `npm run test:all`.',
    '- KEV entries: check whether a deployment runs the affected component; if an attack path reaches an enforcement point, add a case to `test-adversarial.ts` (see SECURITY.md, "Incident-driven hardening").',
    '- When an entry needs nothing more, add it to `HANDLED_KEV` in `threat-intel.ts` with the reason. Close this issue when nothing is open.',
    '');
  return lines.join('\n');
}

async function postJson(url: string, body: unknown): Promise<unknown> {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

async function queryOsv(pkgs: LockedPackage[]): Promise<DependencyFinding[]> {
  const found: DependencyFinding[] = [];
  for (let i = 0; i < pkgs.length; i += 500) {
    const chunk = pkgs.slice(i, i + 500);
    const out = await postJson(OSV_BATCH, { queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })) }) as { results?: { vulns?: { id?: unknown }[] }[] };
    if (!Array.isArray(out.results) || out.results.length !== chunk.length) throw new Error('OSV: unexpected reply');
    out.results.forEach((r, j) => {
      const ids = (r?.vulns ?? []).map((v) => v.id).filter((id): id is string => typeof id === 'string');
      if (ids.length > 0) found.push({ ...chunk[j], ids: [...new Set(ids)].sort() });
    });
  }
  return found;
}

async function main(): Promise<void> {
  const root = __dirname;
  const out = path.resolve(root, process.argv[2] ?? 'threat-intel-report.md');
  const days = 14;
  const now = new Date();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as { version: string };
  const pkgs = [...parseLockfile(JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'))), { name: 'network-ai', version: pkg.version }];

  const deps = await queryOsv(pkgs);
  const kevRes = await fetch(KEV_FEED);
  if (!kevRes.ok) throw new Error(`${KEV_FEED}: HTTP ${kevRes.status}`);
  const feed = ((await kevRes.json()) as { vulnerabilities?: unknown }).vulnerabilities;
  if (!Array.isArray(feed) || feed.length === 0) throw new Error('KEV: unexpected reply');
  const { open: kev, done } = splitHandled(relevantKev(feed, now, days));

  fs.writeFileSync(out, renderReport(deps, kev, days, now, done));
  const findings = deps.length + kev.length;
  console.log(`${pkgs.length} packages checked; ${deps.length} with advisories; ${kev.length} open KEV entries, ${done.length} handled; report: ${out}`);
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `findings=${findings}\nfingerprint=${fingerprint(deps, kev)}\n`);
}

if (require.main === module) {
  main().catch((e) => { console.error(e instanceof Error ? e.message : e); process.exit(1); });
}
