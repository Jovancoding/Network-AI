# Legacy Software Shield

Opt-in (`lib/legacy-shield/`, since 8.2). It lets an agent use old command-line programs, databases, and services without writing commands or SQL, and without ever holding their credentials.

Run the example first: `npx ts-node examples/legacy-shield/index.ts`.

## How a request flows

1. **Extract.** `QuarantinedExtractor` gives the untrusted document to a model without tools. Only an object that fits your schema can come out.
2. **Plan.** Your planner sees the checked values, never the document. It names a template and says which extracted field fills which slot. It cannot supply a value of its own.
3. **Run.** `LegacyMediator`, in its own process outside the sandbox, checks the lease, the approved plan, the blast-radius limits, and the values. It adds the credential and runs the fixed command or statement.
4. **Read back.** The output is untrusted too. It goes through an extractor of its own before anyone uses it.

`LegacyShield` runs all four steps. `LegacyShieldAdapter` makes a shield available as an agent.

## Schemas

| Type | Accepts |
|------|---------|
| `enum` | One of a closed list |
| `id` | A string that matches an anchored pattern; no whitespace, at most 128 characters |
| `int` | A whole number in a range |
| `boolean`, `date` | `true`/`false`; an existing calendar date (`YYYY-MM-DD`) |
| `list` | A bounded list of the types above |
| `text` | Bounded free text without invisible characters |

An `id` pattern always has to match the whole value. Do not write patterns with nested repeats such as `(a+)+`: they can take seconds even on short input.

Nothing is converted: `"5"` is not a number. Unknown and missing fields are refused. A `text` value stays marked as untrusted. The planner sees only its length, and a slot takes it only with `acceptsUntrustedText: true`.

## Templates

```typescript
const cancel = defineTemplate({
  kind: 'command', name: 'cancel-order', effect: 'write',
  program: '/opt/legacy/orders',
  args: ['cancel', { flag: '--order', slot: 'order', check: { type: 'id', pattern: /^ORD-\d{6}$/ } }],
  credentialEnv: { ORDERS_PASSWORD: 'orders' },
});
```

- The program is an absolute path. Shells, interpreters, launchers, and files with a script extension are refused.
- A value fills one argument, or the value part of one fixed flag. It cannot start like an option.
- On Windows, values may not contain `* ? [ ] { } ~` or quotes, because programs built with MSYS or Cygwin expand them into several arguments. Set `allowPatternCharacters: true` for a program that does not.
- SQL is one fixed statement with `:slot` placeholders. Your driver receives the statement and the values separately (`sql` + `params`, `positional`, or `numbered`). Never build a statement from the values.
- Declare `effect: 'read'` only for templates that change nothing. A SQL template that claims it is checked for words that write, but a function can still write, so give read templates a database account that cannot. **Every other template needs a person's approval on each run**, unless you set `requireApproval: false`.

## The mediator

```typescript
const mediator = new LegacyMediator({
  templates: [lookup, cancel],
  workingDirectory: '/var/lib/legacy',
  authorityPublicKeys, authorityThreshold: 2, // as many signatures as the policy requires
  leaseActive: (id, runId) => transport.isActive(id, runId),
  plans,                                   // PlanRegistry; the plan's agent id is the run id
  credentials: { orders: () => readSecret('orders') },
  approve: (request) => askAPerson(request),
  tripwires, onTripwire: () => control.reportTripwire(),
});
mediator.startServer(4712);                // loopback
```

- Grant a template by listing `legacy:<name>` in the lease scope (`scope.tools`) and in the plan (`tools`).
- A request that waits for a person answers `pending` with a ticket. After the approval, the run's current lease and plan are checked again. If the lease was renewed or paused meanwhile, the command starts when the agent next asks with a lease that is active.
- One run may have 10 requests waiting and 2 running at once. `blockRun(runId)` refuses a run and ends what it is running; `stop()` does so for every run. Pass the `signal` your SQL driver receives on to the database.
- Programs do not inherit the mediator's environment. On Windows the system adds a few variables such as `PATH` and `USERPROFILE`; keep credentials out of those.
- Standard error is discarded. Output that reaches the limit is cut, and an end that could be the start of a credential is removed.
- `onEvent` reports `started` before a command begins, then `ran` or `failed`. A command that was stopped is `failed`, so you can tell that it may have had an effect.
- Ending a program also ends the programs it started, unless they left its process group. On Windows only the program itself is ended.
- Credentials go to a program through its environment or standard input, never its arguments. They are removed from the output, also in Base64, hex, and URL-encoded form.
- Set `stopWhen.tripwire: true` in the policy and report `onTripwire` to the lease authority. A decoy credential then stops every run until an operator resumes.

From a sandbox without a network, use `RelayLegacyClient` and start the host's `VsockRelay` with `legacyMediatorUrl: 'http://127.0.0.1:4712'`. Otherwise use `HttpLegacyClient`. HTTP services keep using `EgressProxy`.

## Hardened profile

`profiles/legacy-shield.env.example` holds the environment for a production deployment, and `profiles/legacy-shield.consensus.json` a consensus policy that needs approvals from two model families. Both are in the npm package (`node_modules/network-ai/profiles/`). Check every host before you start it:

```bash
network-ai perpetual doctor --profile legacy-shield --role proxy --authority-threshold 2 \
  --operator-pub operator.pub --policy policy.signed.json --consensus profiles/legacy-shield.consensus.json
```

Only an authority reads the number of required signatures from the policy. For a proxy, a supervisor, and an agent, give the check the same `--authority-threshold` they use. Check the host of the `LegacyMediator` with `--role proxy` and the mediator's value. For `--role agent`, also pass `--node-flags` ([example](hardened-deployment.md#3-posture-gate)).

It exits with 1 unless all of this holds, in addition to the usual posture checks:

- `ASI_STRICT_MODE=enforce`, and no variable that allows legacy keys or turns off durable commits.
- The policy is signed by the operator key and has `humanCheckpointEveryMs`, `stopWhen.tripwire: true`, and an `authorityQuorum` of at least 2.
- The proxy, supervisor, or agent requires at least as many signatures as the policy.
- The consensus policy has `minApprovingFamilies` of at least 2, `familyBalanced: true`, no `agreementThreshold` below 2/3, and no unknown setting.

The check reads the environment it is started in and the files you name. It cannot see what your code does: whether it loads that consensus file, or which `authorityThreshold` you pass to `LegacyMediator` and `LeaseGuard`. Without that option they accept a lease with one signature.

## What it does not protect against

- A document that lies within the rules. A wrong but valid order number passes every check; approval by default is the safeguard for commands that change data.
- A legacy program or database that is itself compromised.
- A template that is too broad, or a driver that builds SQL from the values.
- Credentials that a program prints in a form the scrubber does not know, such as encrypted or split over lines. Give the mediator credentials with as few rights as possible.
- An agent on the same host, under the same user, that can read the mediator's memory or files. Run the mediator as another user.
