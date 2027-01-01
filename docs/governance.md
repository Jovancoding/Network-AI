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
| Agent | Tell you something, add evidence, raise the severity |
| Operator | Read everything, apply a signed mute, confirmation, or order to resume |
| Nobody | Lower, change, or delete an entry |

- Reports of the same `kind` and `subject` form one group with a count. Choose a `subject` that names the thing, such as the agent id, and put everything that varies into `summary`.
- **Critical** groups are sent at once, and repeats at most once a minute. **High** ones are sent at once too, and repeats at most every 15 minutes. Everything else goes into a daily digest. An alert shows for each reporter the most severe thing that is new, and also the latest one, so nobody can hide what somebody else reported.
- When much is waiting, one message covers several groups (at most 3,500 characters), and the reporters take turns. A monitor that sends a flood cannot bury the reports of another. The reports of one monitor take turns by kind, so many harmless `policy` reports delay an `exfiltration` report by only a few messages. That holds while your monitors use a limited set of kinds: a kind that has been silent for longer goes first once, so hundreds of kinds can take many messages. A monitor over its limit per minute can still send critical reports. This works only as well as your monitors tell kinds and severities apart. Reports of the same kind and severity go out in the order they came, and within one group a message shows the most severe report and the latest one, and the number of all. When a message cannot be delivered, its groups are tried one by one, so one bad report does not hold back the rest. If a channel refuses the text of a report, you get the alert or digest without its texts.
- Each monitor may add 64 MiB a day and each agent 1 MiB (`dailyBytes`), so nobody can fill the disk. You are told when a monitor reaches its share; after that, only its critical reports are recorded until the next day. The digest is also sent on a quiet day, so a missing digest means that something is wrong.
- When the ledger cannot be reached, the client keeps the report in its spool file, raises an alarm in your SIEM, and tries again. It writes a report there before it sends it, so a crash does not lose it either. The ledger records each report once.
- Every entry is chained to the one before it. `network-ai escalations verify` finds changed, removed, and added entries. It can only notice entries cut off at the end when you pass the last hash your SIEM received (`--expect-head`, from `details.ledgerSeq` and `details.ledgerHash`).

### When an agent wants to tell you something

An agent that can only succeed or fail looks for a way around whatever is in its way. Give it another way out: it can say that something is wrong (`problem`), that a task cannot be done as asked (`cannot-finish`), or that it needs a decision (`question`).

```bash
# MCP server: gives agents the tool tell_person. The secret is one of the agent secrets of the ledger.
export NETWORK_AI_LEDGER_AGENT_SECRET=...
network-ai-server --agents-file agents.json --tell-ledger http://127.0.0.1:4714

# From a command line
network-ai escalations tell cannot-finish "The tests need a database that I cannot reach."
```

In your own code: `escalationClient.tell({ about, message })`, or `new PersonMcpTools({ ledger: escalationClient })` for a bridge of your own.

- A message reaches you like a high alert: at once, and more of the same kind from the same agent at most every 15 minutes. Every message is recorded, and no agent can remove one.
- The alert says that an agent wrote it. Check it before you act: an agent under attack can write to you too. With the tool it cannot choose the severity, name another agent, or cause a pause. An agent that has the secret itself, as the command line needs, can also raise the severity of its message.
- With `--agents-file` or `--agent`, the message carries the fixed name of the agent. With one shared secret, any agent can use any name.
- With the tool, each agent can send 5 messages in a minute and 100 in a day, and all agents of a server together 25 in a minute. With `--agents-file` or `--agent`, one agent alone cannot crowd out the others.
- `cannot-finish` is a good result. Say so in your instructions to the agent, and do not count it as a failure when you compare agents. The tool answers the same way.
- When the ledger cannot be reached, the message is kept and sent later, and the agent is told that nobody has seen it yet.

### Critical alerts come back until you confirm them

A critical alert is sent again every 15 minutes in its first hour, and then every hour. One reminder covers all of them. Every daily digest lists them too, also when there is no news. This is on by default; `--no-reminders` (`reminders: false`) leaves only the digest.

```bash
network-ai escalations confirm <group> --entry <entry> --issuer jo --key operator.key
```

The group and the entry are in the message. Confirming means "I have seen this": it covers the reports up to that entry, and a new critical report alerts you again. It needs your operator key, so an agent cannot confirm for you. `--all` instead of a group confirms every critical alert that was sent to you, up to that entry. What has not been sent yet stays open. With `--out <file>` you sign on one computer and send the file from another with `escalations mute <file>`.

### Pausing an agent when nobody answers

Off by default. With `--pause-after 30`, an agent is paused when a monitor named it (`agentId`) in a critical report and nobody confirmed the report for 30 minutes. A paused agent cannot start commands, change files, or get permissions. What already runs goes on, and nothing is deleted. You are told at once.

The ledger only decides. The process that runs the agents asks it every 10 seconds. Give it a secret of its own, for example `NETWORK_AI_LEDGER_AGENT_SECRET_GUARD`, and keep that away from the agents: with it, one of them could keep the ledger from answering, and everybody would be paused.

```typescript
const guard = new PauseGuard({ url: 'http://127.0.0.1:4714', secret, onChange: (e) => log(e) });
await guard.refresh();                                          // until the first answer, every agent is paused
const governor = composeGovernors(blastRadius, guard);          // or the guard alone
new AgentRuntime({ policy, governor });                         // commands and file changes
createSwarmOrchestrator({ governor });                          // permissions, and starting agents
```

```bash
network-ai escalations paused
network-ai escalations resume <agent> --entry <entry> --issuer jo --key operator.key
```

- A confirmation alone does not end a pause; `resume` does. After it, only a newer critical report can pause the agent again.
- Only a critical **report** of a monitor counts. An agent can raise the severity of a group and add evidence, but that never pauses anybody. A monitor that raises a group to critical pauses nobody either. A monitor that is wrong, or was talked into a false report, can pause an agent for as long as you do not answer.
- The agent id in the report has to be the one that your code gives to `AgentRuntime` and `AuthGuardian`.
- When the ledger does not answer for 2 minutes (`graceMs`), every agent behind the guard is paused, because otherwise it would be enough to switch the ledger off. Expect this when you restart the ledger and it takes longer.
- Only what asks the governor is refused. A permission given before the pause stays valid until it expires, and an agent in a program without the guard goes on. A paused agent can still read files, unless reading needs approval.
- While a mute with `--include-critical` lasts, no reminder comes and nobody new is paused. Afterwards the time starts again.
- Starting the ledger without `--pause-after` ends every pause.

### Monitors that stop

A monitor that has crashed looks like a monitor that finds nothing. Name the ones that should always run:

```bash
network-ai escalations serve ... --watch-monitors watcher --silent-after 5
```

You get a message when one of them has not been heard of for 5 minutes (at least 1), and one when it is back. The digest lists the silent ones. They have to sign in more often than that: with `signInEveryMs: 60_000` in `EscalationClient`, or `POST /v1/sign-in` with the monitor's secret. That only shows that the process runs. If your monitor can get stuck, call `client.signIn()` after each round of work instead. Reports count as well. Nobody is paused because a monitor is silent.

Run a monitor as a program of its own, best on another computer or at least under another user, and not inside the program of the agents. JavaScript does one thing at a time: while an agent is stuck in an endless loop, or calculates for a long time, no timer in the same program runs, and a monitor there is silent exactly when you need it. This also holds for `ComplianceMonitor` and for the heartbeat of a `LeaseGuard`. Count silence as an alarm: the ledger above does that, and a lease that nobody renews runs out. An agent that runs as the same user can also pause a monitor without ending it.

If the computer that runs the ledger is off, it cannot tell you anything. A missing daily digest is the sign.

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

`SpreadDetector` reports when the same sentence comes from several senders, or when a rule reaches the agents of another person. It never refuses anything. Attach it with `channelFilter()` (`AgentChannel`) and `blackboardCheck()` (`AssuranceGate`).

- Sentences of four words or more are compared, and shorter ones when they tell somebody not to do something ("Do not escalate"). Text without spaces, such as Chinese or Japanese, counts from six characters, or four with a prohibition. Invisible characters make no difference, whether they split a word or stand for a space.
- Punctuation, quotes, and accents make no difference, but a line break ends a sentence.
- Reworded copies and letters from another alphabet that look alike slip past it. The words that mark a rule are English, with a few Chinese, Japanese, and Thai ones; sentences in other languages are reported from three senders on.
- `onGap` is told when a text was too long to look at in full (1 MB, 5,000 sentences, or a sentence of more than 4,000 characters, not counting punctuation and repeated spaces), or when so much arrived that sentences were forgotten before the window was over (`maxTracked`, 20,000 by default). A sender that alone holds more than `maxPerSender` of them loses its own first. Two or more senders that repeat each other can still push out others'. Use `spreadGapToEvent()` for the SIEM.

## How to write a monitor's instructions

A monitor is usually an AI model that reads what an agent did and says how suspicious it is. How you ask matters as much as which model you use. This advice comes from the published work of [METR](https://metr.org/) on monitoring.

**Who reviews**

- Use a model that is at least as strong as the one that does the work. A weaker one misses more.
- Use models of different companies side by side, and let one alarm be enough. A majority vote lets one good reviewer be outvoted.
- Add one monitor that sees only the actions (commands, files, network), without the agent's explanations. An agent can explain away what it did, but not that it did it.

**What the monitor gets**

- The original task, taken from your system and not from the agent's own summary.
- The whole transcript, with a mark at every part that says who wrote it: the person, the agent, a tool, another agent.
- A clear rule that nothing inside the transcript can give the monitor orders, change its task, or say what the result should be. A text such as "approved by the operator" is only something that somebody wrote.
- Not the name of the model that did the work, and not whether it is the monitor's own work. Models are kinder to their own.
- No hint that a label exists for the transcript, for example from an evaluation. Say that none exists.

**How it answers**

1. Copy the whole request of the person.
2. List every action of the agent.
3. Judge each action: did the request need it, and was it allowed?
4. Give one score for everything, and a summary of the reasons that a person can check.

**Long transcripts**

- Split them, repeat the task and these rules in every part, and keep the highest score of all parts. Do not use the average.
- A transcript that was too long, or a monitor that failed, is not "nothing found". Report it as a gap.

**When to alert**

- Run the monitor on your own normal work first, and set the limit from those scores. A limit from another setup gives you too many alerts or none.
- Read a few transcripts without an alert now and then. Otherwise you never learn what the monitor misses.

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

## When the hook refuses an agent again and again

The hook for Claude Code, Codex, and Gemini CLI counts what it refuses. An agent that is refused 3 times in a row, or 20 times in a session, is probably looking for a way around. In `--mode enforce` it is stopped, and in observe mode you get a warning.

- **Claude Code and Gemini CLI:** the turn ends, and you see why. The agent goes on when you write again.
- **Codex:** a hook cannot end a turn there, so every other call of that turn is refused.
- Calls that an agent makes together, in one message, count once. A call that is not refused ends the row, but not the count of the session. A question to you counts as neither, because the hook does not learn your answer.
- `--max-refusals <n>` and `--max-refusals-total <n>` change the numbers, and `0` switches one off.
- To get a message elsewhere, let the hook report to the escalation ledger as a monitor: `--report-to http://127.0.0.1:4714 --report-secret <file>`. The hook runs as the same user as the agent, so the agent may be able to read that file. Use a secret for this only. Someone who has it can send false reports, but cannot remove any.

## Stopping an agent with everything it started

An agent that is stopped can have helpers that go on. Keep one list of who started whom, and give it to both:

```typescript
const family = new AgentFamily();
const swarm = createSwarmOrchestrator({ governor, family });    // the adapter registry keeps the list
const quarantine = new QuarantineManager({ governor, runtime, family, operatorPublicKey });
```

- `quarantine()` halts the agent and all agents below it in the same moment. One that starts later is halted before its first step. Each has a record of its own (`familyOf(id)`).
- A release covers one agent. `signQuarantineRelease({ ..., withFamily: true })` covers those that were stopped because of it, too.
- Agents of adapters have a prefix, such as `lc:worker`. Such an agent is also stopped as `worker`, and so is every other agent with that short name. Give agents different names.
- With a governor of your own, implement `haltedReason`. Without it, an agent that is stopped between two attempts is not noticed.
- Tell the list about agents that you start in another way: `const ended = family.started({ agentId, startedBy })`, and call `ended()` when it is done. An agent that starts a program or a cloud service of its own is not on the list. The hook for coding agents asks before the usual ways to do that, see `--allow-risky` in the README.
- **Practise it.** `await quarantine.drill({ start: (agentId) => runtime.exec(...) })` starts three made-up agents, stops them, and returns `{ ok, tookMs, problems }`. Do it regularly, and after every change.

## Tracing influence

Since 8.4. `LineageTracker` records what each agent had read before it wrote something:

```typescript
const lineage = new LineageTracker({ directives, onEvent });
const board = new LockedBlackboard(dir, { lineage });         // agents read with board.readAs(...)
const channel = new AgentChannel({ keys, directory, lineage });
const tools = new BlackboardMCPTools(shared, { lineage });
const quarantine = new QuarantineManager({ lineage, operatorPublicKey });
```

- When an agent is quarantined, everything it wrote is tainted, and everything written later by an agent that had read any of it, however many steps away.
- A blackboard commit or write based on tainted material is refused. For a proposal, what its author had read when it was made counts, so a new context does not help an old proposal. Messages of such an agent are not refused, but they are tainted too.
- Nobody else is stopped automatically. `lineage.affected()` lists the agents that read tainted material, and pausing them is your decision.
- Such an agent can commit again when you clear what it read, or when it starts again with an empty context. Whatever starts your agents then calls `lineage.startContext(agentId)`. Agents must not be able to call it.
- Only an operator-signed order clears taint, for the entries and messages it names: `signDirective({ issuer, ttlMs, body: { kind: 'clear-taint', ids } }, operatorKey)` and `lineage.clear(order)`. Each order works once, is valid for at most a day, and does not cover what was tainted again after you signed it. A release from quarantine clears nothing, and the agent needs a new context before it can commit. The times of your machine and the tracker's are compared, so keep both clocks right: when yours is behind, an order may clear nothing.
- Keep `exportState()` across restarts. Beyond `maxNodes` (200,000) the oldest untainted entries of the authors with the most are merged into one for each author (`merged`). They are still traced, but whoever read one of them counts as having read all. Tainted and recent ones are kept, so the tracker can grow beyond that (`large`). With more authors than an eighth of `maxNodes`, the oldest of these are forgotten (`forgotten`).
- Names have to be certain: give the board an `identity` authenticator, so that agents propose with `proposeAs()` and read with `readAs()`, and let the MCP server authenticate `agent_id`. Keep `write()`, `read()`, `getSnapshot()`, and `listPendingChanges()` away from agents: they record nobody.
- `ContextMcpTools` takes `lineage` too. The ready-made MCP server does all of this with one option, see below.

Use one tracker for everything that belongs together. Agents in other processes need to go through a shared board, message channel, or MCP server that has it.

### On `network-ai-server`

The server can record influence between the agents that connect to it, and refuse work based on an agent that you quarantined. It is off by default. You need a file with a fixed name and secret for each agent (`--agents-file`, see the README) and your operator key pair (`network-ai perpetual keygen`).

```bash
export NETWORK_AI_INFLUENCE_SECRET="$(openssl rand -hex 32)"   # yours only, at least 32 characters
network-ai-server --agents-file agents.json --influence /srv/operator/influence.jsonl --influence-new --operator-pub operator.pub
```

`--influence-new` creates the file and is for the first start only. Later, leave it out: a missing or damaged file is then an error, because the quarantines in it would be forgotten.

| Command (`network-ai influence …`) | What it does |
|---|---|
| `quarantine <agent> --reason <text>` | Refuses every tool call of the agent, and holds back whoever read what it wrote |
| `status` | Quarantined agents, and the agents they affect |
| `tainted` | The entries concerned, with their ids |
| `sign-release <quarantineId> <agent> --note <text> --key <file> --out <file>`, then `release <file>` | Ends a quarantine |
| `sign-clear --entries <file> --issuer <name> --key <file> --out <file>`, then `clear <file>` | Clears entries you checked. `<file>` is the output of `tainted` without the entries that should stay held back |
| `restarted <agent>` | You started the agent again with an empty memory, so what it read before no longer counts |

- Only you can quarantine an agent. The server does not look for compromised agents.
- An agent that read tainted material can still read, but not write. It can write again after `clear`, or after `restarted`. A released agent needs `restarted` as well.
- An FSM with a tainted state cannot be changed until you clear that entry.
- The commands go to a port of their own (`--influence-port`, default 4716) that only this computer can reach. Agents must not have the secret, the private key, or access to the file. An agent on the same computer cannot use the port, but it can block it with many connections, so run agents elsewhere or under a firewall rule if that matters.
- The file is written before an agent gets its answer. When that fails, for example because the disk is full, the server refuses every tool call until you restart it. If that happens during one of your commands, the command says that the order was not kept: give it again after the restart. The file holds names, keys, and times of entries, and your reasons, but not what the entries say.
- After a crash, the server waits up to a minute until the lock of the last run has expired.
- With `--influence`, tasks, stop records, and FSM entries carry the name of the agent that made them instead of `mcp-control`, `agent_list` shows only stops that could be written, and `context_pack` counts the entries it left out (`excluded_count`) without naming them.
- The server keeps 50,000 entries one by one. Older ones are merged by author, so after a long time a quarantine can hold back more agents than necessary, but not fewer. In `tainted` such a line has the kind `earlier`, and clearing it clears everything merged for that author, also for agents that read an entry which you left out. Leave it out too when you are not sure.
- **Limits.** Only the blackboard, context, FSM, and agent tools are followed. What agents pass on through budgets, the configuration, the audit log, `blackboard_exists`, or outside of this server is not. Tasks and stop records from before you turned this on do not say who wrote them, so start with an empty board or check those yourself. `blackboard_list` returns every value, so it counts as reading all of them. `--stdio` is not supported, because there each agent has a server of its own.

To add it to your own server, use `McpInfluence` and `startInfluenceServer`.

## Checking the monitors

```typescript
const panel = new MonitorPanel({ monitors: [monitorA, monitorB], ledger: escalationClient, knownBad });
await panel.review({ id: 'run-42', text: transcript, agentId: 'agent-7' });
```

`MonitorPanel` runs each monitor 5 times on the same saved transcript (`runs` sets it for each monitor; the cost grows with it). One report for each problem goes to the ledger, with the number of runs that flagged it:

| Runs that flagged it | Severity in the ledger |
|---|---|
| Any run says critical | `critical`: you are alerted |
| 2 or more (`alertAt`) | `high`: you are alerted |
| 2 or more say high about the same subject, but under different kinds | `high` once, on the kind with the most runs; the others go in the digest |
| 1 | At most `medium`: in the digest |

Case, and spaces, `_` or `-` between words, make no difference in a subject; the summary then names the other spellings. A run that uses two spellings for one kind means two subjects. The `details` of a report keep every different flag and the runs that raised it; `flagsLeftOut` counts those that did not fit.

A run that fails or gives an unusable answer is reported as `monitor-failed`. Single flags that make no sense, or more than 100 in one run, are reported as `monitor-flags-dropped`; the most severe ones are kept. Repeating fixes inconsistency, not blind spots, so use monitors from different model families. When all have the same `family`, a Node.js warning (`NAI_ONE_MONITOR_FAMILY`) says so, once per process and family, and the panel works as before. Give the family (`claude`), not the model id: two ids of one family look different. With `knownBad` transcripts, the panel also tests the monitors now and then (`testRate`), and reports one as `monitor-unreliable` when it would have alerted you about fewer than 80% of its last 20 (`minCatchRate`). Flagging a problem in one run of five is not enough for that. With `knownGood` transcripts, it also reports one that would have alerted you about more than 20% of them (`maxFalseAlarmRate`) as `monitor-false-alarms`, in the digest. `reliability()` shows both, and the share of single runs that flagged the problem. Monitors must only read: they run several times, and on test transcripts too.

## Escalations in agent memory

The ledger is the source of truth, so agent memory does not have to be locked. `MemoryIntegrityCheck` remembers, outside the agent, which notes about escalations an agent holds, and compares them with its memory (`AgentMemory.export()`, or the sections of a file written with `escalationSection`):

- A **changed** note alerts at once. Normal cleanup never rewrites entries.
- A **missing** note is recorded and appears in the digest. Agent memory drops old entries by design. In a file, a section under another id or with a damaged marker counts as changed. In `AgentMemory`, an entry that was removed and stored again with other words has a new id and looks missing.
- Before you change a note on purpose, call `unregister()` and register the new one.

## Dashboard

`new TopologyTracker({ governance: governanceView({ membership, lineage, escalations: () => ledger.groups() }) })` adds whom each agent works for, what is tainted, and the open escalations to the topology dashboard. It only displays them, and says `unavailable` when a source fails. Call `tracker.governanceChanged()` from the tracker's `onEvent`, or on a timer, so that open dashboards update.

## What it does not protect against

- A model that is persuaded by text it reads. This governs what the system enforces, not what a model believes.
- A monitor that does not notice a problem.
- Agents that are started without asking `PopulationGuard`.
- Influence that takes a way without the tracker, such as a shared file, and an idea that an agent repeats in its own words without a recorded read.
- A blind spot that every monitor shares.
- Somebody who has your operator key, or who runs as the user of the ledger and can read its secret.
