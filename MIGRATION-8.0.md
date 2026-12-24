# Migrating to Network-AI 8.0

8.0 is a major version because one default changed: **agent message
receivers refuse plaintext**. The message formats, key formats, and
signatures are unchanged, so 7.4 and 8.0 agents interoperate as long as
messages are encrypted, which they have been by default since 7.4.0.

Everything else new in 8.0 (Phases 13 and 15: active defence, quarantine,
tool pinning, host enforcement) is opt-in, apart from the hardening listed
under [Other behaviour changes](#other-behaviour-changes).

## 1. `AgentChannel` refuses plaintext by default

| | 7.4 | 8.0 |
|---|---|---|
| `requireEncryption` default | `false` | **`true`** |
| Received `enc: "none"` message | accepted, reported as `plaintext-received` | refused: `AgentMessageError` code `encryption-required` |
| `seal(..., { encrypt: false })` | sends signed plaintext | **ignored**: the message is encrypted |
| `SwarmTransportClient({ encrypt: false })` | signed plaintext requests | ignored: requests are encrypted |
| `requireForwardSecrecy` default | `false` | `false` (unchanged, see below) |
| `ASI_STRICT_MODE=enforce` | refuses plaintext | refuses plaintext, even with `requireEncryption: false` |

### Who is affected

- **Receivers that still get plaintext**, from 7.3 senders or from code that
  passes `encrypt: false`. On 7.4, these show up as `plaintext-received`
  events on `onEvent` (and as `crypto` events in ASI audit mode).
- **Code that reads `body.payload`** from a sealed message, or sends to a
  recipient whose key card has no key-exchange key. `seal()` now throws for
  that recipient instead of sending plaintext.

### Upgrade order

1. Upgrade every **sender** to 7.4 or later first. 7.4 already encrypts by
   default, and 8.0 receivers accept those messages unchanged.
2. On 7.4, watch `onEvent` for `plaintext-received` (or ASI audit
   `would-deny` events with reason `plaintext agent message received`) and
   fix each sender that still sends plaintext.
3. Reissue key cards created without a key-exchange key
   (`generateAgentKeys()` always includes one).
4. Upgrade receivers to 8.0.

### Temporary opt-out

If a sender cannot be upgraded yet, allow plaintext on the channels that
talk to it, and remove the option once it is upgraded:

```ts
const channel = new AgentChannel({
  keys,
  directory,
  requireEncryption: false,            // accept plaintext and allow encrypt: false
  onEvent: (e) => { if (e.type === 'plaintext-received') log.warn(e); },
});
```

`channel.encryptionRequired` tells you which policy is in force. It is
`true` under `ASI_STRICT_MODE=enforce` whatever the option says.

### Forward secrecy stays opt-in

`requireForwardSecrecy: true` refuses messages encrypted to the long-term
key on the card, and refuses to send to an agent without a current prekey.
It is not the default, because it needs every agent to publish prekeys
(`rotatePrekey()` / `currentPrekey()`; `SwarmTransport` exchanges them
automatically). Turn it on once all of your agents do that. Since 8.1 it is
always on under `ASI_STRICT_MODE=enforce`, where channels publish and replace
their prekeys by themselves.

The static key-exchange key on key cards stays in 8.0. It is the bootstrap
path before a prekey is known. Retiring it is a question for the external
cryptographic review ([docs/audit-scope.md](docs/audit-scope.md) §A4).

## Other behaviour changes

- **More files are guarded by default.** `lib/defence/`, `lib/assurance/`,
  `lib/agent-channel.ts`, `lib/claude-hooks.ts`, `lib/mcp-tool-consumer.ts`,
  `lib/pq-crypto.ts`, and the `defence:*` blackboard keys join the default
  `GuardedPaths`. An agent editing them now needs an operator-signed
  approval, as for the other governance files.
- **`ClaudeHookBridge` denies more ungoverned coding-agent launches.**
  Bypass flags are matched even when quoted or escaped. `--approval-mode
  yolo` and `danger-full-access` are added. A coding-agent launch whose
  arguments come from shell expansion (`$`, backticks, braces, `eval`,
  `xargs`) is denied. Write the arguments literally if a reviewed script
  launches a coding agent.
- **`McpServerAllowList`** (when you use one) refuses launchers given as a
  path (`/usr/local/bin/npx`, `./npx`). Use the bare name, which is resolved
  from absolute `PATH` directories, or list the path in `localCommands`.
- **`MCPToolConsumer` with `pins`** re-lists tools whenever its cache is
  stale, so a changed tool is refused at call time, not only at the next
  explicit listing.

## Perpetual Runtime changes (Phase 15)

- **Self-improvement needs a microVM.** `ImprovementPipeline` with a `lease`
  and a `sandbox` refuses a runner whose `isolation` is not `microvm`
  (Kata or Firecracker). To keep running on gVisor or runc, set
  `sandbox.acceptWeakerIsolation: true` and record why.
- **runc/crun sandboxes fail `io-uring-blocked`.** `perpetual doctor` and the
  posture gate now check that the sandbox cannot reach `io_uring`. Generate a
  profile with `network-ai perpetual seccomp-profile --base
  <docker-default.json> --out sandbox-seccomp.json` and pass it as
  `ContainerSandboxRunner({ seccompProfile })` (and to `doctor
  --seccomp-profile`), or set `kernel.io_uring_disabled=2`. Kata,
  Firecracker, and gVisor runners pass.
- **runc/crun sandboxes fail `reuseport-bpf-blocked` (8.0.1).** The sandbox
  must not be able to attach a BPF program to a `SO_REUSEPORT` group, the
  unprivileged path to CVE-2026-52910 (CISA KEV). Profiles generated by
  8.0.0 allow it and are now refused by `ContainerSandboxRunner`: regenerate
  them with the same `perpetual seccomp-profile` command. The new profile also
  refuses `socketcall`, so 32-bit x86 binaries in the sandbox must use the
  direct socket calls. Kata, Firecracker, and gVisor runners pass. Patch the
  host kernel as well.
- **Adding a TPM counter to existing authority state.** A state file saved
  without a counter, loaded with `state.counter` set, is a fault: the
  authority starts halted until an operator resumes it. Provision the NV
  index (see `lib/perpetual/tpm-counter.ts`), start once with the counter,
  and resume. With a counter and a PCR anchor, a reboot is accepted and
  reported as a `'state'` event.
- **`LeaseAuthority` emits `'state'` events.** Exhaustive `switch`es over
  authority events need a case for it.
- **Leases may carry `claims.keyRelease`**, and attestation evidence may have
  kind `spdm`. Code that validates lease claims or attestation kinds against
  a fixed list must accept them.
- **Composite key-release evidence: one nonce per device.** Device slot `i`
  must attest to `deviceNonce(nonce, i)` (exported), not the challenge nonce
  itself, and the device verifier must return a `deviceId` (for example a hash
  of the SPDM device certificate). Two slots answered by the same device are
  refused. Pin accepted devices per slot with `deviceIds` in the policy.
- **Supervisor file reads are strict.** Lease, runs, and heartbeat files
  must be regular files (no symlinks, FIFOs, or devices) under a size cap
  (256 KiB for a lease); a lease path that is anything else halts the run
  with a generic reason.
- **`LeaseGuard` has an `onLease` hook.** Use `leaseFileWriter(file)` to
  publish the current lease for the out-of-band `perpetual supervisor`.
- **The `agent-user-in-tss` posture check** fails on Linux when the agent
  user is in the `tss` group (or can reach `/dev/tpmrm0`). Remove it from
  the group, or accept the risk with `--accept-risk agent-user-in-tss`.

## Later 8.x releases

**8.1**
- **Assurance mode:** the blackboard refuses `Map`, `Set`, buffers, and similar objects, and stores a `Date` as ISO text. Store plain objects and arrays, and bytes as Base64.
- **Command rules** are matched per argument, and blocked or approval-required rules also apply to other spellings of the same command. Under `ASI_STRICT_MODE=enforce`, replace open rules such as `node *` or `npm *` with the subcommands you need (`npm test`, `npm run *`). Run in `audit` mode first; it reports these as `would-deny`.
- **`enforce` mode** requires forward secrecy between agents (publish prekeys if you share a directory without `SwarmTransport`) and refuses `durability: 'none'`, also from `NETWORK_AI_MINIMAL=1` or `NETWORK_AI_FSYNC=0`.

**8.2**
- **`enforce` mode:** `perpetual authority` and `perpetual proxy` need at least two lease authorities, or `--accept-risk single-authority`.
- **TPM anchors:** a configuration PCR above 15 is refused under `enforce`, because it can be reset without a reboot.
- **`Map`, `Set`, and `Date` values** keep their type on the blackboard, also with assurance on. A `Date` now comes back as a `Date` instead of ISO text once the board was reloaded, and each read returns a new copy, so changing a `Map` you have read no longer changes the board. MCP tools and the CLI print the plain JSON form. A value that contains one of these is stored as JSON as a whole, also on the memory and CRDT backends: `NaN` becomes `null`, and a `bigint` is refused.
- A blackboard key must not contain a line break. Such an entry damaged the file. Keys with spaces now survive a restart.
- `lib/legacy-shield/`, `lib/command-policy.ts`, `lib/safe-fs.ts`, and `lib/plain-data.ts` are guarded: agents need a signed approval to change them.

**8.3**
- **`ContextComposer` output:** the header of an item from an agent now reads `### (from <agent>; authority: none) <key>`, and lines in its text that start with `#` are quoted with `> `. Adjust code that parses it.
- **`enforce` mode:** an item with a `sourceAgent` is pinned only with a valid operator directive.

**8.4**
- **Programs by name:** `ShellExecutor` and the other parts that start programs find a bare name only through absolute `PATH` entries, and no longer in the working directory. If you relied on that, write the path (`./tool`) in the command and in its allow rule. A directory inside the working directory that `PATH` names absolutely is still searched (`npm run` adds `node_modules/.bin`): keep such entries out of the environment of agent hosts, or do not let agents write there.
- `lib/program-path.ts` is a guarded path.

## Checklist

- [ ] All senders on ≥ 7.4; no `plaintext-received` events for a week
- [ ] No code depends on `encrypt: false` producing plaintext
- [ ] Key cards all carry a key-exchange key
- [ ] Any `requireEncryption: false` has an owner and a removal date
- [ ] Governance edits by agents go through signed approvals
- [ ] Self-improvement runs on a microVM runner (or `acceptWeakerIsolation` is justified)
- [ ] `perpetual doctor` passes `io-uring-blocked`, `reuseport-bpf-blocked`, and `agent-user-in-tss`
- [ ] Authorities that gain a TPM counter were resumed once by an operator
- [ ] Full test suite green (`npm run test:all`)
