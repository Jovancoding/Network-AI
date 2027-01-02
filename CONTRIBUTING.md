# Contributing to Network-AI

Network-AI is a solo-maintained project with high quality standards. Contributions are welcome but must meet strict requirements.

## Before You Start

**All contributions require prior discussion.** Do not open a pull request without an approved issue first.

1. **Open an issue** describing the problem or feature
2. **Wait for maintainer approval** before writing code
3. Only after approval, fork and implement

Unsolicited PRs without a linked, approved issue will be closed.

## Requirements for All Contributions

### Code Quality

- All 10,045 existing tests must pass (`npm run test:all`) — CI runs every suite on Node 20, 22, and 24 for each pull request
- Zero TypeScript compile errors (`npm run typecheck`)
- New features must include tests with >90% branch coverage
- Follow existing code style and patterns
- No new runtime dependencies without prior approval

### Security

- No hardcoded secrets, keys, or credentials — test fixtures build fake credentials at runtime (e.g. `['sk', 'live', '123'].join('-')`), because CI's secret scan reads test files
- No new network calls without explicit justification
- Input validation required on all public API entry points
- Path traversal and injection protections where applicable
- New network listeners bind loopback by default and fail closed without a secret
- New HTTP servers use `lib/server-guards.ts` — `createHardenedServer`, `assertAuthenticatedBind`, `parseRequestTarget`, `readRequestBody`, `parseJsonObject`, `bearerToken` / `matchesSecret` — and get a row in `test-server-conformance.ts`, which fails for a server it does not know. Paths are contained with `InputSanitizer.isPathInside` / `sanitizePath`; secrets, tokens, and MACs are compared with `matchesSecret` or `timingSafeEqual`, never `===`. Do not write another parser for a format that already has one
- **Security fixes search for variants.** Before a fix is merged, search the codebase for the same pattern (same API misuse, same missing check, same parser) and list in the PR what you searched and what you found; fix or file every instance. Add a test that fails on the pattern where one can be written
- New signatures use hybrid post-quantum keys (`generateSigningKeyPair()`, `lib/pq-crypto.ts`); never add Ed25519-only signing
- Changes to `lib/asi/`, `lib/perpetual/`, or `lib/assurance/` must keep the control invariants intact — configuration can only be tightened at runtime, the external stop works without agent cooperation, agents never modify their own limits, spending stays inside operator-signed ceilings, and verification fails closed — and must add regression tests for each invariant they touch

### Documentation

- JSDoc on all exported functions and classes
- Update README.md if adding user-facing features
- Update CHANGELOG.md under `[Unreleased]`

## Pull Request Process

1. Fork the repository and create a branch from `main`
2. Implement your change with tests
3. Run the full test suite:
   ```bash
   npm run test:all   # 10,045 tests across 74 suites
   npm run typecheck
   ```
4. Open a PR referencing the approved issue
5. Fill out the PR template completely
6. Wait for review -- the maintainer reviews all PRs personally

### PR Review Criteria

- Does it solve the approved issue?
- Are tests comprehensive?
- Is the code clean and idiomatic TypeScript?
- Does it maintain backward compatibility?
- Does it introduce any security concerns?

## What We Accept

- Bug fixes with reproduction steps and tests
- Security improvements
- Performance optimizations with benchmarks
- New adapter implementations (following `BaseAdapter` pattern)
- Documentation improvements

## What We Do Not Accept

- Breaking API changes without a migration path
- Features that add external runtime dependencies
- Options that let an agent loosen its own limits, renew its own lease, or bypass a guarded path, kill switch, or budget ceiling
- Code that reduces test coverage
- Cosmetic-only changes (formatting, renaming)
- AI-generated code without human review and testing

## Development Setup

Requires Node.js 20.19 or newer (the post-quantum library is loaded with `require()` of an ES module).

```bash
git clone https://github.com/Jovancoding/Network-AI.git
cd Network-AI
npm install
npm run test:all  # Run all 10,045 tests (74 suites)
npm run test:all -- --shard 2/4  # The second of the four parts that CI runs
npm run test:phase4  # Phase 4 behavioral control plane tests only
npx ts-node test-perpetual.ts         # Perpetual Runtime: leases, durable authority state, egress, CLI
npx ts-node test-perpetual-safety.ts  # Perpetual Runtime: guarded paths, sandbox, sentries, pipeline, budget
npx ts-node test-pq-crypto.ts         # Post-quantum signatures
npx ts-node test-assurance.ts         # Adversarial assurance, fact checking, restart state
npx ts-node test-phase20.ts           # Network surfaces, transport auth, secure agent messaging
npm run typecheck  # Type-check
```

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
