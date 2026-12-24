# External Review Scope Pack

For the external cryptographic review (roadmap 14.1) and the independent
penetration test (14.2). Hand this document, the tagged release, and the
test commands below to the reviewers. It describes what to review, how each
construction is meant to work, which properties it should provide, and the
questions we want answered. It is not a claim that those properties hold:
that is what the review is for.

- **Version under review:** 8.0.0 (the message formats have not changed since 7.4.0;
  8.0 changes defaults, not formats).
- **Language / runtime:** TypeScript on Node.js ≥ 20.19 (`node:crypto` plus
  `@noble/post-quantum` 0.7.1, pinned exactly, pure JavaScript).
- **Owner contact:** see [SECURITY.md](../SECURITY.md) (private advisories).
- **Out of scope:** the correctness of `@noble/post-quantum` and OpenSSL
  primitives themselves (report misuse, not primitive bugs); framework
  adapters (`adapters/`) beyond how they hand credentials to the egress
  proxy; example code.

---

## Part A — Cryptographic review (14.1)

### A1. Hybrid signatures — `lib/pq-crypto.ts`, `lib/perpetual/signing.ts`

| | |
|---|---|
| Algorithms | `ed25519+ml-dsa-65` (default; FIPS 204) and `ed25519+slh-dsa-sha2-128s` (FIPS 205, long-lived keys) |
| Signature | `Ed25519(edPrefix ‖ msg) ‖ PQ.sign(msg, context)`; fixed length per scheme |
| Domain separation | `edPrefix = "<domain>\0"`, PQ `context = "<domain>"`, domain `nai-hybrid-v1` (ML-DSA) or `nai-hybrid-slh-sha2-128s-v1` (SLH-DSA) |
| Verification | Both halves must verify; the length must equal the scheme's exact length; the claimed `alg` must match the key's scheme |
| Key id | `SHA-256(edPrefix ‖ Ed25519 SPKI DER ‖ PQ public key)[0..8]` (16 hex chars) |
| Legacy | Ed25519-only keys refused unless `NETWORK_AI_PQ_LEGACY=allow` (warned once and audited; never under `ASI_STRICT_MODE=enforce`) |
| Keys at rest | PEM with an Ed25519 PKCS#8 block plus a scheme-labelled post-quantum seed block; strict parser (`parsePublicKeyPem`, `parsePrivateKeyPem`) |
| Split signing | `hybridSchemeParams`, `signPostQuantumHalf`, `toSigner` let an HSM hold the Ed25519 half |

**Intended properties.** A forgery needs both Ed25519 and the post-quantum
scheme broken (or a key compromise). The Ed25519 half of a hybrid
signature is never a valid plain Ed25519 signature over the same message,
and halves cannot be moved between schemes. Algorithm downgrade (hybrid →
Ed25519, ML-DSA → SLH-DSA) is refused.

**Questions.**
1. Is the combiner (concatenation, both halves over the same message) sound
   against stripping, cross-scheme, and mix-and-match attacks?
2. Is a truncated 64-bit key id enough for its uses (directory lookup,
   lease issuer, log id)? Signatures are always verified with the full key the
   id looks up; confirm that no path trusts the id alone.
3. Are the PEM parsers strict enough (trailing data, duplicate blocks,
   mismatched seed and public key)?
4. Any use of the PQ "pure" API that should have been "pre-hash", or the
   other way round?

### A2. Canonical JSON — `lib/asi/canonical.ts`

Every signed object is signed (and every hash taken) over
`canonicalJson(value)`: `JSON.stringify` of a copy with object keys sorted
recursively (JavaScript default sort, i.e. UTF-16 code-unit order),
`undefined` members dropped, nesting capped at 64, `bigint` rendered as a
decimal string, and objects rebuilt with a null prototype so a
`__proto__` key stays data (fixed in 7.3.0).

**Known differences from RFC 8785 (JCS)**, to assess:
- `bigint` → string, so `1n` and `"1"` canonicalise identically.
- `Date` and other class instances canonicalise by their own enumerable
  keys (a `Date` becomes `{}`); `toJSON` is not called.
- `NaN` / `Infinity` become `null` (as in `JSON.stringify`).
- No Unicode normalisation; lone surrogates are emitted as `JSON.stringify`
  does.

**Questions.**
1. Can two different inputs that a verifier would treat differently produce
   the same canonical bytes on any signed format (A1, A3, A5)?
2. Each format carries its own `v` tag (`nai-lease-v1`, `nai-msg-v1`, …)
   inside the signed object, and all are signed under the same hybrid
   domain. Is the in-payload tag enough to prevent cross-protocol
   signature reuse, or should the domain include the format?
3. Do parsers reject members the signer did not sign (extra keys,
   duplicate keys after `JSON.parse`)?

### A3. Agent messages — `lib/agent-channel.ts`

Format `nai-msg-v1`. The header is `{ v, id (128-bit random), from, to, kind,
issuedAt, expiresAt }`. The sender signs `header ‖ body` (canonical JSON,
A1) with its own hybrid key, whose card the directory authority signed.

**Encryption** (`enc = x25519-mlkem768+aes-256-gcm`):

```
(kemCt, ss) = ML-KEM-768+X25519.encapsulate(recipientKemPub)   // @noble hybrid.js ml_kem768_x25519
info        = "nai-msg-v1\0" ‖ canonicalJson(header) [‖ "\0prekey\0" ‖ kemKeyId]
key         = HKDF-SHA256(ikm = ss, salt = kemCt, info, 32)
iv          = random 96 bits
ct, tag     = AES-256-GCM(key, iv, plaintext = canonicalJson(payload), aad = SHA-256(canonicalJson(header)))
body        = { enc, kem: kemCt, iv, ct, tag [, kemKeyId] }      // base64url
signature   = sender.sign(canonicalJson(header ‖ body))
```

**Intended properties.**
- Confidentiality against a harvest-now-decrypt-later adversary (hybrid KEM).
- The message key is bound to the sender, the recipient and the message id,
  so re-signing a captured ciphertext under another sender's name stops it
  from decrypting (surreptitious forwarding).
- Integrity and sender authenticity through the outer signature;
  sign-then-verify order: the signature is checked before decapsulation.
- Replay: each `(from, id)` is accepted once while unexpired (lifetime
  ≤ 10 min and clock skew 30 s by default; `maxTtlMs` can be raised to
  24 h and `maxClockSkewMs` to 10 min), with a per-sender cap. `exportState()` /
  `restoreState()` carry this across restarts.
- **8.0 default:** receivers refuse `enc: "none"`, and `encrypt: false` is
  ignored unless the channel sets `requireEncryption: false`.
  `ASI_STRICT_MODE=enforce` overrides that opt-out.

**Questions.**
1. Is HKDF with `salt = kemCt` and the header in `info` a sound key schedule?
   Is the GCM nonce (random, one key per message) safe as used?
2. Is it acceptable that the KEM ciphertext is outside the GCM AAD (it is
   covered by the outer signature and by HKDF salt)?
3. Is the IND-CCA security of the hybrid KEM combiner in
   `@noble/post-quantum` (X-Wing-style) used correctly (key and ciphertext
   lengths checked: public 1216 B, ciphertext 1120 B)?
4. Does a decryption failure leak an oracle (all failures map to one
   `decrypt-failed` code, after signature verification)?
5. Can a key-compromise-impersonation (KCI) attack work given that
   messages are signed, not MAC'd?

### A4. Prekeys and forward secrecy — `lib/agent-channel.ts`

Format `nai-agent-prekey-v1`: `{ agentId, kemKeyId, kemPublicKey, issuedAt,
expiresAt }`, signed by the agent's own key (not the directory authority).
`kemKeyId = SHA-256("nai-agent-prekey-v1\0" ‖ pub)[0..16]` (32 hex chars),
checked against the key on publish. The directory keeps only the newest
prekey per agent (strictly increasing `issuedAt`) and drops it on
revocation.

- Lifetime 5 min – 24 h (default 1 h); rotated at half-life by `currentPrekey()`.
- The secret is kept until `expiresAt + maxTtl + skew`, then overwritten with
  zeros (`fill(0)`) by a timer that does not keep the process alive. This is
  best effort, since the JavaScript runtime may hold copies.
- `close()` erases every prekey secret at once.
- At most 64 live prekeys; publishing backs off after a failure.
- Messages without `kemKeyId` use the long-term card key; there is no
  forward secrecy for those. `requireForwardSecrecy` refuses them. It is
  always on under `ASI_STRICT_MODE=enforce` (since 8.1), where channels publish
  and replace prekeys on a schedule; otherwise it stays **opt-in**, because it needs every agent to publish prekeys and
  `SwarmTransport` to fetch them.

**Questions.**
1. Is the forward-secrecy claim accurate, given JavaScript memory semantics
   and the long-term card key fallback?
2. Can an attacker force the fallback (for example by suppressing the prekey
   exchange in `SwarmTransport`) without the receiver noticing? Receivers
   can detect it by setting `requireForwardSecrecy`.
3. Should the static key-exchange key on cards be retired once prekeys are
   universal? We kept it in 8.0 as the bootstrap path. An alternative is a
   signed one-time prekey bundle, as in X3DH.

### A5. Other signed formats

All of these use A1 over A2 and are verified by the listed functions:

| Format (`v`) | File | Purpose |
|---|---|---|
| `nai-agent-card-v1` | `lib/agent-channel.ts` | Directory-authority-signed binding of agent id → signing key + KEM key |
| `nai-lease-v1`, `nai-policy-v1` | `lib/perpetual/types.ts`, `signing.ts`, `lease-authority.ts` | Operator policy and authority leases; k-of-n quorum (`verifyLeaseQuorum`), skew 30 s |
| `nai-sth-v1` | `lib/perpetual/merkle-audit.ts` | Signed tree heads; RFC 6962 hashing (leaf `0x00`, node `0x01`), inclusion and consistency proofs |
| `nai-checkpoint-v1`, `nai-snapshot-v1`, `nai-authority-state-v1` | `lib/perpetual/` | Verified snapshots and authority state, rollback detection |
| `nai-rotation-v1` | `lib/perpetual/key-rotation.ts` | Old key signs the new key |
| `nai-assurance-v1`, `nai-authz-v1`, `nai-stage-approval-v1` | `lib/assurance/` | Commit receipts, separation-of-duties authorisations, staged approvals |
| `nai-capability-v1` | `lib/asi/proof-gate.ts` | ProofGate capabilities |
| `nai-quarantine-release-v1`, `nai-evidence-v1`, `nai-replica-manifest-v1` | `lib/defence/` | Signed quarantine release, incident evidence bundles, off-host replica manifests |
| `nai-anchor-v1`, `nai-quote-v1` | `lib/perpetual/tpm-anchor.ts`, `attestation.ts` | TPM anchoring journal and attestation quotes |
| `nai-authority-state-v1` `epoch` / `stopDigest` | `lib/perpetual/authority-state.ts`, `tpm-counter.ts` | TPM NV counter bound into signed authority state (Phase 15.3) |
| `nai-bpf-manifest-v1` | `lib/perpetual/ebpf.ts` | Operator-signed SHA-256 pins of the BPF objects a loader may attach (Phase 15.6) |
| `claims.keyRelease`, `nai-composite-evidence-v1` | `lib/perpetual/key-release.ts`, `lease-authority.ts` | Key-release requirement digest bound into leases; CPU + per-device (SPDM) evidence bound to one challenge; device slot `i` attests to `deviceNonce(nonce, i)` = SHA-256(`"nai-device-nonce-v1\0" ‖ nonce ‖ "\0" ‖ i`) and must report a distinct `deviceId` (Phase 15.8) |

**Questions.** Are there replay, freshness, or rollback gaps (missing
expiry, missing nonce, reuse of a quorum signature across leases)? Is the
TPM anchor format robust against reordering?

### A6. Other primitives

- HMAC-SHA256 tokens and grants (`security.ts`, `lib/auth-guardian.ts`).
- AES-256-GCM at rest (`DataEncryptor`).
- Constant-time secret comparison (`lib/server-guards.ts`: SHA-256 digests,
  then `timingSafeEqual`).
- Hash-chained audit log (`SecureAuditLogger`, ASI `HashChainSink`).

---

## Part B — Penetration test (14.2)

Run after Phase 12, so the known bug classes are already gone (see the
variant table in [THREAT_MODEL.md](../THREAT_MODEL.md) §7).

| Target | Entry points | Goal |
|---|---|---|
| Control-plane APIs | the thirteen servers listed in `test-server-conformance.ts` (dashboards, MCP SSE / Streamable HTTP, A2A, ApprovalInbox, SwarmTransport, LeaseAuthority, EgressProxy, LegacyMediator, EscalationServer, vsock relay), all guarded by `lib/server-guards.ts` | Unauthenticated access, auth bypass, DoS beyond the documented caps, Host / Origin bypass |
| Sandbox escape | `ContainerSandboxRunner`, `FirecrackerSandboxRunner`, `KataSandboxRunner`, `AgentRuntime` | Reach the host, the network outside the egress proxy, or the governance files |
| Egress bypass | `EgressProxy`, adapters (BYOC) | Use a credential outside the plan, reach an unlisted destination, read a credential |
| Governance tampering | `GuardedPaths`, `LeaseGuard`, `AssuranceGate`, `PlanRegistry`, quarantine | An agent changes its own limits, lease, policy or trust score, or outlives a halt |
| Agent-to-agent | `AgentChannel`, `SwarmTransport`, blackboard | Impersonation, replay, plaintext downgrade, injection relayed between agents |
| Tool supply chain | `MCPToolConsumer`, `McpServerAllowList`, `ClaudeHookBridge` | Rug-pull tool definitions, result injection, ungoverned coding-agent launch |
| Hardware stop path (Phase 15) | `LeaseSupervisor`, `haltCgroup`, `BpfNetworkCutoff`, `DeviceCutoff`, `teardownMicroVm`, seccomp profiles | Outlive a revoked lease: escape the run cgroup, keep a socket or a GPU, reach `io_uring`, roll the authority state back across a reboot |
| Key release (Phase 15) | `KeyReleaseGate` in front of the key broker | Obtain a model or data key without an active lease, with stale or replayed evidence, or with a swapped GPU |

Invariants that must hold (see [references/perpetual-runtime-plan.md](../references/perpetual-runtime-plan.md) §2):
I1 an external stop works without the agent's cooperation; I2 agents never
modify their own limits; I3 spend stays inside signed ceilings; I4 code on
the agent host cannot cause a lease to be issued or extended.

---

## Evidence to start from

```bash
npm ci
npm run typecheck
npm run test:all            # every suite
npx ts-node test-pq-crypto.ts            # A1
npx ts-node test-phase20.ts              # A3, A4 (AgentChannel, SwarmTransport)
npm run test:adversarial                 # compromised-agent scenarios
npm run test:owasp                       # OWASP Agentic Top 10 evidence
npx ts-node test-server-conformance.ts   # every network server against one attack set (Phase 12.3)
npx ts-node test-perpetual-fuzz.ts       # network parser fuzzing (Phase 12.6)
npx ts-node test-hw-enforcement.ts       # hardware stop path and key release (Phase 15)
```

- [docs/owasp-evidence.md](owasp-evidence.md): risk → control → test → result.
- [THREAT_MODEL.md](../THREAT_MODEL.md): assets, adversaries, and the variant-analysis table.
- [SECURITY.md](../SECURITY.md): past advisories and their fixes.
- The Lean 4 model of the decision core (`references/formal/PerpetualCore.lean`, in the repository, not in the npm package).

## Reporting

Report findings through a private GitHub security advisory. Each finding is
fixed before or after 8.0 depending on severity, credited in `SECURITY.md`
and the CHANGELOG, and added to the variant table so its whole bug class is
searched for.
