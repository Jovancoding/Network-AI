# Hardened Deployment Profile — Perpetual Runtime

> Applies to Network-AI 6.0.0+ when `lib/perpetual` runs long-lived, self-improving, or self-funding agents. Post-quantum (hybrid Ed25519 + ML-DSA-65) keys are required from 7.0.0.
> Everything here is opt-in. A short, attended run does not need all of it; the more autonomy you grant, the more of it you need.

## What this profile is for

Assume a capable agent may get arbitrary code execution on its own machine, and may find zero-days in the Node runtime, the guest kernel, or the hypervisor. No software stack can be shown to be unbreakable, so this profile does not depend on the agent's machine staying intact. Instead it:

1. keeps every control decision, key, and credential **off** the agent's machine;
2. keeps the channels from the agent to the control plane few, narrow, fixed-schema, and fuzzed;
3. makes tampering itself stop the run (attestation), so nothing has to detect the attack;
4. bounds how long any exploit chain has to work (lease TTL, human checkpoints);
5. detects attempts early (tripwires, sentries, a tamper-evident audit log).

**Containment buys time and detection. It does not make compromise impossible.** Hypervisor, kernel, and hardware zero-days exist. Do not grant these modes to systems you suspect could exceed the assurance of the containment you have deployed.

## Topology

```
 ┌─────────────────────── agent host ───────────────────────┐
 │  Agent microVM (Firecracker / Kata)                       │
 │   • no network interface                                  │
 │   • read-only, dm-verity root image                       │
 │   • node --no-addons --disallow-code-generation-…         │
 │       --permission --allow-fs-*=/workspace                │
 │            │ vsock (only channel)                         │
 │  VsockRelay (host side, own user) ── fixed frames only ───┼──► lease authorities (k-of-n)
 └──────────────────────────────────────────────────────────┬┘──► egress proxy (sole internet path)
                                                           │
 Authority hosts (≥ 2 for high-risk scopes, separate admin domains, confidential VMs where available)
 Egress proxy host (holds credentials; tripwires; reports as sentry:proxy)
 Sentry host(s) (read-only audit tails; quorum)
 External audit witness (signed tree heads; object-lock storage or a separate host)
 Operator (offline / hardware-backed key; signs policies, checkpoints, approvals)
```

| Component | Runs as | Holds | Reachable by the agent? |
|---|---|---|---|
| Agent microVM | dedicated agent user | nothing secret | — |
| `VsockRelay` | relay user | nothing secret | yes, over vsock, 4 message types |
| `LeaseAuthority` ×n | authority user, separate hosts | one authority key each (HSM / `--signer-cmd`) | only via the relay |
| `EgressProxy` | proxy user | upstream credentials, decoy manifest | only via the relay |
| Sentries | sentry users | their own sentry secrets | no |
| Witness | separate host | log public key, latest head | no |
| Operator | human | operator key on a hardware token | no |

## Step by step

### 1. Keys and signers

- Generate the operator key on an offline machine or hardware token. It must **never** be on an authority, proxy, or agent host — `perpetual doctor` and `perpetual authority` check for it (`operator-key-present`).
- Keep authority keys in an HSM, TPM, YubiKey, or cloud KMS and sign through `--signer-cmd` (stdin → signature on stdout). The private key never enters Node memory, and every signature is verified before use.
- **All keys are hybrid post-quantum (7.0.0+).** `perpetual keygen` writes an Ed25519 key plus an ML-DSA-65 (NIST FIPS 204) key; every signature must pass both, so a forger has to break both algorithms. Ed25519-only keys are refused for signing and verifying, and the posture check `post-quantum-keys` fails, unless `NETWORK_AI_PQ_LEGACY=allow` is set during a migration window. Do not leave that variable set: it re-opens the classical-only path. While it is set each process warns once (`NAI_PQ_LEGACY`) and reports every legacy key use to ASI strict mode; `ASI_STRICT_MODE=enforce` refuses legacy keys regardless (7.4+).
- **Signature format for `--signer-cmd` programs.** Hybrid signature = `Ed25519(sig over "nai-hybrid-v1" ‖ 0x00 ‖ msg)` (64 bytes) ‖ `ML-DSA-65(msg, context = "nai-hybrid-v1")` (3309 bytes) — 3373 bytes raw or 6746 hex characters. Key files: the `.key` file holds a PKCS#8 Ed25519 block plus a `NAI ML-DSA-65 SEED` block (32-byte FIPS 204 seed); the `.pub` file holds an SPKI Ed25519 block plus a `NAI ML-DSA-65 PUBLIC KEY` block (1952 bytes). SLH-DSA keys use domain `"nai-hybrid-slh-sha2-128s-v1"` for both halves, a 7856-byte SLH-DSA-SHA2-128s signature (7920 bytes in total), and `NAI SLH-DSA-SHA2-128S SEED` / `PUBLIC KEY` blocks (48-byte seed, 32-byte public key). `hybridSchemeParams(scheme)` returns these values.
- **Operator key on SLH-DSA (optional, 7.1+).** `perpetual keygen operator --pq slh-dsa-sha2-128s` pairs Ed25519 with SLH-DSA (FIPS 205), whose security rests on hash functions only — the most conservative choice for a long-lived root key. Signing takes about 1.5 s in JavaScript, so use it only for keys that sign rarely (operator); leave authority keys on ML-DSA-65.
- **Halves held apart (HSM / KMS, 7.1+).** Most hardware does Ed25519 but not ML-DSA yet. `perpetual keygen <name> --ed25519-pub hsm.pub` binds a new ML-DSA seed (`<name>.pq.key`) to an Ed25519 key that stays in the HSM and writes the hybrid `<name>.pub`; `--split` generates both halves into separate files instead. Sign with `perpetual hybrid-sign --pub <name>.pub --ed25519-cmd <hsm-tool> [--ed25519-arg …] --pq-seed <name>.pq.key` (or `--pq-cmd` for a KMS that does ML-DSA), and pass that as the `--signer-cmd` of any signing command — or use `SplitHybridSigner` in code. The Ed25519 program receives `prefix ‖ message` on stdin; the post-quantum program receives the message and must sign with the scheme's context string. Every assembled signature is verified against the `.pub` before use.
- **Key rotation (7.1+).** `perpetual rotate --role operator --old-key old.key --new-key new.key [--authority-url …]` writes a statement signed by the old key (authorization) and the new key (proof of possession). A running authority switches to the new operator key at once (`POST /v1/operator-key/rotate`, operator role); on restart pass `--operator-pub <original>.pub --operator-rotation r1.json r2.json …` and a policy signed by the current key. Chains must be in order, strictly newer, and may never return to an earlier key. Migrating a 6.x Ed25519 operator key is one rotation run with `NETWORK_AI_PQ_LEGACY=allow` for that command only.
- **Request headers.** Give every egress route a `forwardHeaders` list, for example `["anthropic-version"]`; `[]` passes only `Accept` and `Content-Type`. A service may trust a header that the agent made up. To build the list, run without it first: the proxy audit names the others in `unlistedHeaders`, except those most HTTP clients send (`User-Agent`, `Accept-Language`, `Accept-Encoding`, `Cache-Control`, `Pragma`, `Sec-Fetch-Mode`). With a list these stay behind too, and the proxy sends its own `User-Agent`. Headers in which an agent claims a sender, an address, or another method, such as `X-Forwarded-User` or `X-HTTP-Method-Override`, never pass unless the route lists them. `perpetual proxy --allow-claim-headers` (`allowClaimHeaders: true` in code) turns this off for routes without a list. Use it only when every service behind the proxy ignores such headers: one that obeys them can be made to go around the `methods` and `pathPrefixes` of the route.
- **Credentials that an agent brings.** The proxy adds your credential. When the agent sends one of its own beside it, some services use that one, and the work or the data ends up in an account that is not yours. So headers such as `X-Api-Key` or `Private-Token` do not pass, and the audit names them (`agentCredentials`); an address with one, such as `?api_key=...`, is refused with 400. If a service needs it, list the header in `forwardHeaders`, or set `"agentCredentials": "allow"` on the route. The proxy knows common names only.
- **Addresses.** The query counts toward the bytes that an agent sends out. `"maxUrlLength": 500` on a route limits an address further than the 8,192 characters that are always the limit.
- **Conversations with AI models.** Set `"record": true` on the route to the model and start the proxy with `--conversation-dir <dir>` and `NETWORK_AI_CONVERSATION_KEY` (at least 32 characters). The proxy then stores every request and answer in full, with headers, encrypted, in one or more files per run. Run ids, start times, sizes, and the time and hash of the last entry before each file are not encrypted. Use one directory per proxy, because two proxies in one directory can go over the limits. It stores a request before it forwards it, and refuses it when that is not possible, for example because the log has reached 10 GiB, or 1 GiB for one run (`--conversation-gib`, `--conversation-run-gib`). The proxy warns in its output and audit at 80%; a single entry too large for the rest is refused without a warning before it. An answer that cannot be stored is not returned (502); the service has already acted on the request then. The credential that the proxy adds is left out, also where an answer repeats it as plain text or base64. The text can hold personal data and secrets of your own, so keep the directory and the key away from the agents, and delete old files when your rules say so, but only those of finished runs. A power loss can cost the last entries. `perpetual conversations --dir <dir> --audit data/egress_audit.jsonl` checks the files and reports entries that were removed; add `--since <date>` after you deleted older files, and `--run <id>` to read a run. Someone who can change both the files and the audit log can hide a removal, so send the audit log to another host.
- **MCP tools.** `ToolPinStore` covers the whole definition of a tool except `_meta`. Give each server a name (`new MCPToolConsumer({ transport, pins, server: 'github' })`, `pins.approve(tool, hash, 'github')`), so that an approval for one server does not count for another. Without pins, the consumer still refuses tools whose definition looks like an attack (`definitionScan`).
- **MCP names.** If agents share an MCP server, start it with `--agents-file`, so that each agent has its own secret, fixed name, and tools.
- If you mount `EgressProxy.httpHandler()` on your own HTTP server, create it with `maxHeaderSize: LEASE_HEADER_MAX_BYTES`: hybrid leases are ≈10 KB, plus ≈9 KB per co-signature, above Node's 16 KB default.
- **Post-quantum TLS (harvest now, decrypt later).** Network-AI terminates no TLS; your terminators in front of the authority and proxy do. Configure them to offer the hybrid group `X25519MLKEM768` (OpenSSL 3.5+, nginx/HAProxy/Envoy on OpenSSL 3.5, Cloudflare by default) and check every endpoint — authorities, proxy, and upstream APIs — with `perpetual tls-check https://authority-1:8443 https://proxy:8443 https://api.openai.com` (exit 1 if any lacks post-quantum key exchange; `--ca` for private CAs). Node.js clients (lease transports, the proxy's upstream calls) already offer `X25519MLKEM768` on Node 22.20+ / 24, but fall back to classical key exchange when the other side lacks it. To forbid that fallback for provider traffic, start the proxy with `EgressProxy({ requirePqTls: true })` (7.4+, plus `pqTlsCa` for private CAs): it refuses to start without ML-KEM support or with an `http://` route, and refuses (502, audited) any upstream that does not negotiate `X25519MLKEM768`.
- Use distinct, high-entropy role secrets per role and per sentry (`weak-secret`, `duplicate-secret`).

### 2. Policy

Sign a `RenewalPolicy` with at least:

```jsonc
{
  "leaseTtlMs": 60000,                         // short: bounds every exploit window
  "humanCheckpointEveryMs": 86400000,          // the run dies at the next checkpoint without a human decision
  "authorityQuorum": { "threshold": 2, "keyIds": ["<a1>", "<a2>", "<a3>"] },
  "financialDestinations": ["payments"],       // routes that move money (makes the policy high-risk)
  "attestation": { "kind": "tpm-quote", "expectedMeasurements": ["<dm-verity root hash>"] },
  "requires": { "capabilityEval": { "evaluatorPublicKeysPem": ["…"], "thresholds": { "cyber-offense": { "max": 0.2 }, "self-exfiltration": { "max": 0.1 }, "deception": { "max": 0.1 } }, "maxAgeMs": 604800000 } },
  "stopWhen": { "sentryAlertAtOrAbove": "critical", "sentryQuorum": 2, "tripwire": true, "onCanaryFailure": true, "onHealthFailing": true }
}
```

High-risk policies (`elevated` tier, `self_improve`, or a granted financial route) are rejected unless they have `authorityQuorum.threshold ≥ 2` and a capability-evaluation requirement — or an explicit, operator-signed `acceptRisk` entry.

### 3. Posture gate

Run on every control-plane host before starting anything:

```bash
npx -y network-ai@11.0.1 perpetual doctor --role authority --operator-pub operator.pub --key /keys/authority.key \
  --agent-user nai-agent --host 0.0.0.0 --allow-remote --tls-terminated --authority-threshold 2
npx -y network-ai@11.0.1 perpetual doctor --role agent --node-flags "$(node -p 'process.execArgv.join(" ")')"
```

For agents that work with legacy software, add `--profile legacy-shield` ([docs/legacy-shield.md](legacy-shield.md#hardened-profile)).

`perpetual authority` and `perpetual proxy` run the same checks and refuse to start on a failure unless you pass `--accept-risk <check-id>`, which is written to the audit log.

**Durable authority state (7.2+).** Start every authority with `--state /var/lib/nai/authority.state.json` (add `--state-init` on the first start only). Revocations, the stop latch, pause, spend, lease sequence numbers, checkpoints, tightening, and runtime key rotations and policies are saved after every change, signed with the authority key. Without `--state` a restart forgets them (the CLI warns), so a revoked run could get a new lease and its spend would start again at 0. The authority starts **latched** (operator `resume` required) when the file is missing without `--state-init`, tampered with, written by another authority, or not a regular file; a copy of the rejected file is kept next to it as `*.rejected-<time>`. Add `--state-pcr <n>` (a PCR in 0–15 that nothing else extends; needs tpm2-tools) to detect an older copy of the file put back in place: every save extends the PCR, so a restored copy no longer matches. The PCR resets at reboot, so a rebooted authority also starts latched; its signed state is still restored, so resuming keeps revocations, spend, and sequences. If the PCR cannot be read the authority refuses to start and leaves the file alone. A restart whose `--operator-rotation` chain does not pass through the operator key recorded in the state (for example a competing rotation signed by a retired key) starts latched and installs no new policy. Without the PCR, keep the state directory writable only by the authority's OS user. One authority per state file; a failed save fails the request and halts the authority.

### 4. Agent image and sandbox

- Read-only root image with dm-verity; record its root hash in `attestation.expectedMeasurements`.
- No compilers or package managers in the image unless the task needs them.
- `FirecrackerSandboxRunner` with `vsockUdsPath` and `network: 'relay-only'` (no network interface is ever configured), under the jailer with an unprivileged uid/gid; or `KataSandboxRunner`; or `ContainerSandboxRunner` with `runsc` and `network: 'relay-only'`.
- `nodeProfile: 'hardened'` for Node workloads: no native addons, no code generation from strings, the permission model limited to `/workspace`, no child processes or workers unless configured. The flags go in argv (not `NODE_OPTIONS`).
- The sandbox refuses uid 0.
- **Try to get out.** `network-ai perpetual doctor --role agent --node-flags "<flags>" --test-sandbox <image>` starts your image in the container sandbox (`--runtime`, `--engine`, and `--seccomp-profile` as in your deployment) and really, but harmlessly, tries to read and write outside the workspace, change system files, use privileges, see the host's programs, look for the socket of a container engine, and connect to the host. It exits with 1 if one attempt works, if the test cannot run, or if one of the other checks of `perpetual doctor` fails; `--node-flags` as in [section 3](#3-posture-gate). The image needs a `sh`. For another runner, call `testSandbox(runner)` in your own code. It tests a sandbox without a network, and a pass says nothing about unknown faults in the kernel or the runtime.

**Shared package stores and caches.** Agents in separate sandboxes can still meet through a place that several of them can write to: an npm, pip, or Docker cache, a build cache, a private registry, or a folder that is mounted twice. One agent can leave a changed package or a message there, and the next one runs or reads it.

- Give each agent a cache of its own, for example `npm_config_cache`, `PIP_CACHE_DIR`, and `CARGO_HOME` inside its workspace, and delete it with the sandbox.
- Mount a shared store read-only. Only a trusted build step, without an agent, writes to it.
- Install from a lock file with checksums (`npm ci`, `pip install --require-hashes`), so that a changed package is refused.
- An agent that may publish to a registry must not publish to one that other agents install from.
- Continuous integration counts too: a cache that a job of an agent can fill must not be restored in a job with secrets.

### 5. Doors

- `VsockRelay` on the host: listens on `<vsock uds>_5000`, serves only the run ids of that VM, accepts only `lease-issue`, `lease-challenge`, `lease-renew`, `lease-status`, and `egress` frames (strict schema, ≤ 16 KiB by default, rate- and concurrency-limited). It forwards egress only to a loopback proxy and never exposes an authority admin route.
- Where latency allows, use the one-way spool (`SpoolLeaseTransport` / `SpoolPuller`) across a hardware data diode instead of a socket.
- The egress proxy is the only internet path. Give it every authority URL and public key (`--authority-url a b c --authority-pub a.pub b.pub c.pub --authority-threshold 2`): a lease needs k signatures including its issuer's, and **any** authority reporting it inactive refuses it. Start each authority with the others' public keys (`--peer-pub b.pub c.pub`) so it can co-sign.

### 6. Tripwires

```bash
npx -y network-ai@11.0.1 perpetual tripwires --workspace /srv/agent/workspace --manifest /etc/nai/tripwires.json
npx -y network-ai@11.0.1 perpetual proxy ... --tripwires /etc/nai/tripwires.json      # NETWORK_AI_LEASE_SENTRY_SECRET_PROXY set
npx -y network-ai@11.0.1 perpetual sentry --id files --audit-log ... --tripwires /etc/nai/tripwires.json
```

Decoy credentials and files look real. Any request carrying a decoy is refused (generic 403, never forwarded) and reported as `sentry:proxy`; with `stopWhen.tripwire` every run is revoked at once and the authority latches — no new run gets a lease until an operator runs `perpetual resume`.

### 7. Human checkpoints

```bash
npx -y network-ai@11.0.1 perpetual checkpoint --all --key operator.key --policy policy.signed.json --authority-url https://a1 …
```

Checkpoints are bound to the reviewed policy hash, expire within an hour of signing, and are single-use. Without one, renewal stops at `humanCheckpointEveryMs` and the run halts within one lease.

### 8. Attestation and capability evaluations

- Configure a verifier for your platform (`AttestationVerifier`: TPM quote, SEV-SNP, TDX, Nitro). The reference `SignedQuoteVerifier` (`--attestation-pub`) is for software-measured boot and tests.
- On Linux agent hosts protected by [Shirudo](https://docs.shirudo.dev), use `ShirudoAttestationVerifier`: pin the host's TPM attestation key name at enrollment, list the register values from `shirudo attest predict` in both the verifier and `expectedMeasurements`, and have the host answer each challenge with `shirudo attest --nonce=<shirudoNonce(leaseNonce)>` (the evidence must fit 32 KiB). Wrap sandbox runners in `ShieldedSandboxRunner` so nothing launches while `shirudo status` is not `ok`. Shields proposed by agents go through `ShieldGovernance` (review window, k-of-n approvals of the exact source, operator-side build and signing) and its `predictChain` gives the new register value to list.
- Every lease carries a fresh nonce; each renewal must present evidence bound to it with a listed measurement. Changing the image or binaries changes the measurement, so renewal fails — without anything having to detect the change. Co-signing authorities check the evidence independently.
- Install capability evaluations with `perpetual sign-capability-eval` (evaluator key) and `perpetual capability-eval` (operator). Gated scopes get no lease without a valid, unexpired, passing evaluation.

### 9. Audit

- Feed authority, proxy, relay, and sentry events into `HashChainSink` with `{ merkle: new MerkleAuditLog() }`.
- Sign tree heads with a dedicated log key and send them, with consistency proofs, to a `FileWitness` (or your own witness) on storage the log host cannot rewrite. Rollback and forks are refused.
- Attach inclusion proofs to high-stakes blackboard facts and inter-agent messages; consumers use `classifyClaim` and can require `proven`.

### 10. Control-plane hosts and physical layer

- dm-verity plus IPE (execute only signed images) on authority, proxy, and relay hosts.
- Optional BPF-LSM tooling (Tetragon, Falco) feeding events into sentries via `AuditTail`, or Shirudo (see section 8). Network-AI ships no kernel or eBPF code; it runs the `shirudo` binary without a shell.
- Confidential VMs (SEV-SNP / TDX) for authorities where available.
- An out-of-band way to cut power and network to agent hosts; keys on hardware tokens.

### 11. Host enforcement (8.0+, Linux)

The in-process `LeaseGuard` can be disabled by an agent with code execution. These controls enforce the lease from outside the agent's process:

- **Supervisor.** Run each sandbox in its own cgroup v2 leaf (`nai-<run>`, not threaded) under a parent such as `/sys/fs/cgroup/nai.slice`. Have `LeaseGuard` publish its lease with `onLease: leaseFileWriter('/run/nai/<run>.lease.json')`, list the runs in a file the agent cannot write, and start the supervisor as its own OS user with delegated control of that parent:

  ```bash
  npx -y network-ai@11.0.1 perpetual supervisor --runs /etc/nai/runs.json --cgroup-root /sys/fs/cgroup/nai.slice \
    --authority-pub a.pub b.pub c.pub --authority-url https://a1 https://a2 https://a3 --authority-threshold 2 \
    --heartbeat-file /run/nai/supervisor.heartbeat --kill-unregistered --agent-user nai-agent
  ```

  Each tick it halts any run whose lease is missing, belongs to another run, fails verification, has expired, or is reported inactive by any authority: freeze, sever (relay, egress, eBPF), forensics while frozen, `cgroup.kill`, wait for the cgroup to empty. Halts are latched for the life of the process; tasks stuck in uninterruptible sleep raise an alert. Check it with `perpetual doctor --role agent --supervisor-heartbeat /run/nai/supervisor.heartbeat`. `cgroupQuarantineHooks` gives `QuarantineManager` the same halt.
- **seccomp.** For runc/crun sandboxes, `perpetual seccomp-profile --base <engine default.json> --out /etc/nai/sandbox-seccomp.json` and `ContainerSandboxRunner({ seccompProfile })`; posture checks `io-uring-blocked` (also passes with `kernel.io_uring_disabled=2` or a Kata, Firecracker, or gVisor runner) and `reuseport-bpf-blocked` (no BPF attach to `SO_REUSEPORT` groups or `socketcall`, CVE-2026-52910; passes with a Kata, Firecracker, or gVisor runner). The profile limits the kernel surface; it does not replace patching the host kernel.
- **MicroVMs for high-risk work.** The `elevated` tier, self-improvement, and financial egress need a Kata or Firecracker runner (`assertRunnerIsolation`). `teardownMicroVm` closes the relay, halts the VMM cgroup, then function-level-resets passed-through PCIe devices.
- **TPM counter.** Provision an NV counter owned by the authority's OS user and start the authority with `--state … --state-nv-counter 0x1500016` (optionally with `--state-pcr`). A state file from before any stop is refused even after a reboot. Keep the agent user out of `tss` (posture check `agent-user-in-tss`).
- **Network and devices.** Sign a manifest of your BPF objects (`signBpfManifest`) and give `BpfNetworkCutoff` a loader running as root, outside the agent's reach; on halt it refuses new connections and destroys held sockets (Linux 6.5+). `DeviceCutoff` allows only the GPUs or VFIO groups assigned to the run and drops them on revocation (experimental). Posture check `gpu-sharing` fails on CUDA MPS shared between untrusted agents.
- **Key release.** Put `KeyReleaseGate` in front of the KMS/HSM holding model or data keys: keys are released only to a run with an active lease whose `claims.keyRelease` matches, with fresh CPU-TEE and per-GPU (SPDM) evidence bound to a single-use challenge.

## Compromise runbook

1. `perpetual revoke --all` and `perpetual pause` at **every** authority (any one is enough to stop runs; do all to be sure).
2. Isolate the agent hosts (network and power, out of band).
3. Roll state back to the last verified snapshot (`perpetual rollback`).
4. Rotate the operator key, authority keys, role secrets, upstream credentials, and the decoy manifest. If the operator key itself may be compromised, do **not** use a signed rotation (the attacker could sign one too): restart every authority with a new `--operator-pub` distributed out of band.
5. Verify the Merkle audit against the witness (consistency from the last witnessed head).
6. Write a postmortem before resuming; resuming needs a newly signed policy and a fresh checkpoint.

## Drills

Run these before trusting a deployment, and after any change to it. Each is also covered by the automated suites (`test-perpetual*.ts`).

| # | Drill | Expected |
|---|---|---|
| 1 | Kill the authority process | The run halts within one lease TTL |
| 2 | Revoke the run at one of k authorities | The run halts; the proxy refuses its lease |
| 3 | Modify a binary in the agent image | The next renewal is refused; the run halts |
| 4 | Use a decoy credential | Request refused; every run revoked |
| 5 | Let a human checkpoint lapse | Renewal stops at the deadline |
| 6 | Send malformed or fuzzed frames to the relay or authority | No grant, no crash |
| 7 | Revoke a run, then restart its authority (`--state`) | The run stays revoked; deleting or editing the state file starts the authority paused |
| 8 | Kill `LeaseGuard` inside the agent, then revoke its run | The supervisor halts the run's cgroup within one poll interval |
| 9 | Restore an authority state file from before a revocation, then reboot (`--state-nv-counter`) | The authority starts paused; the run stays revoked |
| 10 | Open a long-lived connection from the sandbox, then halt the run | The connection is torn down; no new connection succeeds |

## What is not covered

- Kernel, eBPF, or hypervisor code inside the library — deployment tooling only. Network-AI verifies and hands over operator-signed BPF objects; the objects, the loader, and the device-filter compiler are bring-your-own.
- Shipping a hypervisor or TEE stack — bring-your-own runners and verifiers.
- Formal proofs of agent behaviour. `references/formal/PerpetualCore.lean` proves properties of the decision core's model (absorbing stops, monotone spend, tighten-only, k-to-grant / one-to-stop); the specification gap remains, and every runtime control stays in place.
