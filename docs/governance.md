# Governance for Large Groups of Agents

Opt-in (`lib/governance/`, since 8.3). It gives monitors a direct line to you that agents cannot silence, makes standing rules carry your signature, and caps what a whole group of agents can do.

## Escalation ledger

Monitors report problems to a ledger that you own, in a process of its own:

```bash
# As a user the agents do not have. One secret for each caller, all different.
export NETWORK_AI_LEDGER_SECRET=...                   # key of the hash chain
export NETWORK_AI_LEDGER_OPERATOR_SECRET=...
export NETWORK_AI_LEDGER_MONITOR_SECRET_WATCHER=...
export NETWORK_AI_LEDGER_AGENT_SECRET_WORKER=...
network-ai escalations serve --file /var/lib/escalations/ledger.jsonl --operator-pub operator.pub \
  --notify-cmd /usr/local/bin/notify-me | your-siem-forwarder
```

Keep the file in a directory the agents can neither read nor write. The command writes every entry as a JSON line to standard output; send that to your SIEM. If the forwarder ends, the ledger goes on and tells you. Use one that keeps reading: on Linux and macOS, a full pipe makes the ledger wait. Only one process can open a ledger; after a crash the next one may have to wait up to a minute.

The program you name gets every message as JSON on its standard input (`text` is ready to send) and has to exit with 0. Otherwise the ledger tries again.

```typescript
const ledger = new EscalationClient({ url: 'http://127.0.0.1:4714', secret, spoolFile: '/var/lib/watcher/escalations.spool', siem });
await ledger.report({ severity: 'high', kind: 'sandbox-escape', subject: 'agent-7', summary: 'wrote outside its sandbox' });
```

| Who | May do |
|-----|--------|
| Monitor | Report a problem, add evidence, raise the severity |
| Agent | Add evidence, raise the severity |
| Operator | Read everything, apply a signed mute |
| Nobody | Lower, change, or delete an entry |

- Reports of the same `kind` and `subject` form one group with a count. Choose a `subject` that names the thing, such as the agent id, and put everything that varies into `summary`.
- **Critical** groups are sent at once, and repeats at most once a minute. **High** ones are sent at once too, and repeats at most every 15 minutes. Everything else goes into a daily digest. An alert shows for each reporter the most severe thing that is new, and also the latest one, so nobody can hide what somebody else reported.
- When much is waiting, one message covers several groups (at most 3,500 characters), and the reporters take turns. A monitor that sends a flood cannot bury the reports of another. When a message cannot be delivered, its groups are tried one by one, so one bad report does not hold back the rest. If a channel refuses the text of a report, you get the alert or digest without its texts.
- Each monitor may add 64 MiB a day and each agent 1 MiB (`dailyBytes`), so nobody can fill the disk. You are told when a monitor reaches its share; after that, only its critical reports are recorded until the next day. The digest is also sent on a quiet day, so a missing digest means that something is wrong.
- When the ledger cannot be reached, the client keeps the report in its spool file, raises an alarm in your SIEM, and tries again. It writes a report there before it sends it, so a crash does not lose it either. The ledger records each report once.
- Every entry is chained to the one before it. `network-ai escalations verify` finds changed, removed, and added entries. It can only notice entries cut off at the end when you pass the last hash your SIEM received (`--expect-head`, from `details.ledgerSeq` and `details.ledgerHash`).

### Mutes

```bash
network-ai escalations sign-mute <group> --hours 48 --issuer jo --key operator.key --out mute.json
network-ai escalations mute mute.json
```

A mute holds back the alerts of one group for at most 7 days. It holds back critical ones only with `--include-critical`, and then for at most 24 hours. Muted reports are still recorded and listed in the digest. What is still open when the mute ends is sent. End one early with `escalations sign-revoke <directive id>` and send that the same way.

## Signed directives

A standing rule is an order only when it carries an operator's signature. `signDirective` signs its text, the people whose agents it covers, and its end (at most 90 days). Passing it on cannot widen or extend it, and the same text without the signature is information.

```typescript
const composer = new ContextComposer({ directives: new DirectiveVerifier({ operatorKeys: [operatorPublicKey] }) });
await composer.compose([{ key: 'currency', text: '', pinned: true, directive }], { task, budgetTokens, audience: directory.membership(agentId) ?? undefined });
```

- A verified directive is shown under a header made only of signed fields, with its own signed text. The header of everything that comes from an agent starts with `(from <agent>; authority: none)`, based on who wrote it. Lines in its text that look like a header are quoted, and under `enforce` the whole text.
- `DirectiveVerifier.revoke()` ends a directive early. Keep `exportState()` across restarts, or it works again.
- An agent's item without a valid directive cannot be `pinned` under `ASI_STRICT_MODE=enforce`. Otherwise it stays pinned and the process warns once (`NAI_AGENT_PINNED`).
- An agent with several sponsors is covered by a directive only when all of them are.

`SpreadDetector` reports when the same sentence comes from several senders, or when a rule reaches the agents of another person. It never refuses anything: reworded copies slip past it. Attach it with `channelFilter()` (`AgentChannel`) and `blackboardCheck()` (`AssuranceGate`).

## Whose agent is it

`signAgentKeyCard(keys, authorityKey, { principal: 'ann', org: 'acme' })` puts the person an agent works for on its signed card. A shared agent lists all of them as `sponsors`. `AgentDirectory.membership()` returns them. Cards without these fields stay valid.

`SponsorGovernor` refuses whatever is not allowed to every sponsor. `commonScope()` gives the scope that several leases have in common.

## Group caps

```typescript
const membership = (id: string) => directory.membership(id);
const governor = composeGovernors(
  new BlastRadiusGovernor({ limits: { actionsPerMinute: 60 } }),   // per agent: halts it. Refusals by the others do not count.
  new SponsorGovernor(membership, (principal) => access[principal]),
  new GroupGovernor({ membership, perPrincipal: { actionsPerMinute: 300 }, global: { actionsPerHour: 20_000 } }),
);
```

A group at its cap is refused until the time window moves on. Nobody is halted, so one agent cannot stop its peers for good. No cap is on by default; start with `mode: 'monitor'` to find the right numbers. Once principals have caps, an agent without a known principal is refused.

Limits on the number of agents belong in the signed lease policy:

```json
{ "scope": { "tier": "standard", "tools": ["agent_spawn"], "population": { "maxLiveAgents": 50, "maxSpawnDepth": 2 } } }
```

`PopulationGuard` enforces them: `new PopulationGuard(() => leaseGuard.currentLease?.claims.scope)`. Pass it to `StrategyAgent({ population })`, or call `admit()` and `release()` where you start agents. Pass the agent that asked for a new one as `parent` (`pool.spawn(taskId, parent)`): without it, the new agent counts as started by the run itself, and the depth limit has no effect. A tightened policy can lower these limits and never raise them.

## What it does not protect against

- A model that is persuaded by text it reads. This governs what the system enforces, not what a model believes.
- A monitor that does not notice a problem.
- Agents that are started without asking `PopulationGuard`.
- Somebody who has your operator key, or who runs as the user of the ledger and can read its secret.
