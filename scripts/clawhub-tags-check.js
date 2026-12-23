#!/usr/bin/env node
/**
 * clawhub-tags-check.js — published ClawHub tag check for network-ai
 *
 * Reads the public skill record from ClawHub and fails unless every tag that
 * clawhub-publish.js moves (PUBLISH_TAGS) exists, and every tag points at the
 * version in skill.json or a newer one. Read-only: it never logs in and
 * never changes ClawHub.
 *
 * Run it AFTER publishing. Before a publish, `latest` still names the previous
 * release, so the check fails by design (which is why it is not part of
 * clawhub-check.js).
 *
 * Usage:   node scripts/clawhub-tags-check.js   |   npm run clawhub:tags
 * Exit:    0 = every tag current   1 = stale tag, bad response, or no network
 */

'use strict';

const fs = require('fs');
const path = require('path');

const { PUBLISH_TAGS, SKILL_SLUG } = require('./clawhub-publish.js');

const SKILL_URL = `https://clawhub.ai/api/v1/skills/${SKILL_SLUG}`;
const TIMEOUT_MS = 30_000;

/** Parse a plain x.y.z version into numbers, or return null. */
function parseVersion(value) {
  const m = typeof value === 'string' ? /^(\d+)\.(\d+)\.(\d+)$/.exec(value) : null;
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/**
 * List every problem with the tags in a ClawHub skill record.
 * Anything that cannot be read as a version counts as a problem (fail closed).
 *
 * @param {unknown} record   Parsed response of GET /api/v1/skills/<slug>
 * @param {string}  expected Version every tag must reach (skill.json)
 * @returns {string[]} One line per problem; empty when all tags are current
 */
function findTagProblems(record, expected) {
  const want = parseVersion(expected);
  if (!want) return [`skill.json version is not x.y.z: ${JSON.stringify(expected)}`];

  const skill = record && typeof record === 'object' ? record.skill : undefined;
  if (!skill || typeof skill !== 'object' || skill.slug !== SKILL_SLUG) {
    return [`response is not the ${SKILL_SLUG} skill record`];
  }
  const tags = skill.tags;
  if (!tags || typeof tags !== 'object' || Array.isArray(tags)) return ['response has no tags'];

  const problems = [];
  for (const tag of PUBLISH_TAGS) {
    if (!Object.prototype.hasOwnProperty.call(tags, tag)) problems.push(`${tag} is missing`);
  }
  for (const [tag, value] of Object.entries(tags)) {
    const have = parseVersion(value);
    if (!have) {
      problems.push(`${tag} has an unreadable version: ${JSON.stringify(value)}`);
      continue;
    }
    const diff = have[0] - want[0] || have[1] - want[1] || have[2] - want[2];
    if (diff < 0) problems.push(`${tag} points to ${value}, older than ${expected}`);
  }
  return problems;
}

async function main() {
  const { version } = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'skill.json'), 'utf8'));
  const res = await fetch(SKILL_URL, { redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`ClawHub answered HTTP ${res.status}`);
  const problems = findTagProblems(await res.json(), version);

  if (problems.length > 0) {
    console.error(`FAIL: ${problems.length} ClawHub tag problem(s), expected ${version} or newer:`);
    for (const p of problems) console.error(`  - ${p}`);
    console.error('The public record can lag by a minute: if you just published, wait and run this again.');
    console.error('Move a tag with: clawhub skill tag <skill> <version> --tag <tag>');
    process.exitCode = 1;
    return;
  }
  console.log(`PASS: every ClawHub tag points to ${version} or newer.`);
}

module.exports = { findTagProblems };

if (require.main === module) {
  main().catch((err) => {
    console.error(`FAIL: could not check ClawHub tags: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
