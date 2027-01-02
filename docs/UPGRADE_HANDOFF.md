# Cutos upgrade handoff · 2027-01-02

> **Historical snapshot.** Work resumed after this pause. See [current status](UPGRADE_ROADMAP.md#pending-summary) and [verification results](PHASE_0.md#verification-after-resuming-work) before using these notes. The temporary test processes have been stopped.

**Paused during dashboard integration testing.** The latest local code commit at the pause was `fa93aad` on `master`. The dashboard work below is still in the working tree. Preserve it, including the three untracked files. Start with the dashboard tests before adding more features.

Read [Phase 0](PHASE_0.md) for the deployment checklist and [the roadmap](UPGRADE_ROADMAP.md) for scope and commit rules. Its pending summary still says all 13 areas are untouched. The progress log and this handoff describe the partial implementations more accurately.

## Exact stopping point

The production Next.js build succeeded after adding the optional issuer field to `SessionPayload`. The HTTPS OIDC test passed. In the combined test run, the foundation suite failed at `dashboard/tests/foundation.mjs:73` because the login response had no Set-Cookie header. A diagnostic rerun with extra logging returned HTTP 200 and passed the foundation tests. The original failure is unexplained. Do not mark the combined suite green yet.

1. Inspect `git status --short`, `git diff` and the three new files below. The repository also has pre-existing README, branding, demo, monitoring and benchmark edits and a deletion of `docs/ARCHITECTURE.md`. Preserve those separately. The chat route already had a branding edit before this work. Avoid bulk staging or resetting.
2. From the repository root, run the commands below. Redis 7, redis-cli, OpenSSL and Node are required. If the combined suite fails again, inspect the login status and sanitized error response before splitting the cookie. Check Redis bridge readiness and the 500 ms limiter timeout. Never print cookies or tokens.
3. Add the OIDC test to the dashboard CI job, which currently runs only the foundation suite. Test hybrid search with candidate IDs, filters and an unavailable LanceDB. Test the chat catalog with empty evidence, unsupported prompts and actual ClickHouse results. Verify both direct block routes and playbooks send no requests in preview mode, with protected targets, or on an impact-query failure.
4. Review the diffs, then commit the dashboard changes in focused groups. Record each SHA, checks and blockers in both phase documents. The configured identity was checked against the roadmap. No push is requested.

```sh
git status --short --branch
git log -10 --oneline
cd dashboard
npm ci
npx tsc --noEmit
NEXT_TELEMETRY_DISABLED=1 npm run build
node --test tests/foundation.mjs tests/oidc.mjs
```

The temporary native stack was stopped at the pause. Local diagnostic files and a Redis 7.4.2 build were left under `/private/tmp/cutos-89699rdw` on this Mac. If still present, prepend its `redis-7.4.2/src` directory to PATH. The temporary directory includes a disposable signing key and synthetic test data. Keep it out of Git. The [playground instructions](../demo/playground/README.md) are the portable starting point.

## Uncommitted dashboard work

| Area | Files under dashboard/ | Current behavior and limits |
|---|---|---|
| 11 · OIDC | `package.json`, `package-lock.json`, `src/middleware.ts`, `src/app/api/auth/route.ts`, `src/lib/auth.ts`, `src/lib/session.ts`, **new** `src/lib/oidc.ts`, **new** `tests/oidc.mjs` | Authorization code flow with PKCE, state, nonce, signed ID token validation, MFA, exact tenant and group checks. Setting CUTOS_OIDC_ISSUER disables password login. The issuer must supply tenant_id, groups and amr containing mfa. A temporary HTTPS issuer exercised positive and negative cases. Real IdP integration and storage isolation remain open. |
| 1 · Search | `src/app/api/events/search/route.ts`, `src/app/search/page.tsx` | Fixed the page's HTTP method and result mapping. Hybrid mode queries up to 50 attack embeddings and applies ClickHouse filters to text or candidate matches. Vector errors fall back to text. Verify IDs and result rendering against live LanceDB. |
| 8 · Analyst queries | `src/app/api/ai/chat/route.ts` | Replaced the placeholder with fixed read-only queries for recent verdicts, escalations and security alerts. Includes SQL, timing, row counts and citations. A zero-row answer is unverified. No generative model or counterfactual rescoring is implemented. |
| 9 · Response | **new** `src/lib/containment.ts`, `src/lib/soar.ts`, `src/app/api/{block-ip,block-user,soar/playbooks}/route.ts` | Preview by default. Checks protected targets, active exceptions and recent discarded-event share. Removes request-supplied webhook destinations. Leave CUTOS_SOAR_DEMO_EXECUTION off. An approval flag is insufficient for independent authorization. Dual approval, timed leases and verified rollback remain open. |

## Committed work

| Commit | What changed |
|---|---|
| `c4e0914`, `ea804ee`, `ef3914d`, `3aead1b`, `7faefab` | Foundation cleanup, trace propagation, signed agent output, dashboard RBAC and Redis state, deployment rendering and Vector CI fix. |
| `b455ed1` | Converted 22 model files to forward-only Git LFS pointers. Local hashes and LFS integrity passed. Old blobs remain in older commits. |
| `2f75f0b` | Fixed source IP and timeline handling. Added optional Verifier checks against the trigger row and active exceptions under VERIFY_TRIGGER_ROWS=true. |
| `929cd78` | Offline incident export verification against a separately retained Merkle digest. Tampering, reordering, truncation and duplicate padding tests passed. |
| `fe07728` | Single-node Compose definition, synthetic replay, read-only viewer, Chrome test, [screenshot](../demo/playground/replay.png) and [recording](../demo/playground/replay.webm). |
| `66da74c` | Recorded foundation decisions, deployment gaps and local measurements. |
| `504e780` | Bounded Sigma selection compiler, RE2, ClickHouse batch evaluation and matching backtester. 20 rules validated, including one new structured SSH rule. The other 19 use legacy logic. |
| `68efa87`, `fa93aad` | Repaired the shutdown offset race and bounded agent deduplication. Removed 64-bucket message collisions. |

At the pause, a read-only remote lookup returned `68efa87` for GitHub master while the local tracking ref still showed `504e780`. Recheck refs before synchronizing. No push, force-push, visibility change or history rewrite was performed by this session.

## Verification scope

The native single-node run used Vector, Kafka, the Go consumer, ClickHouse, v8 ONNX Triage, Hunter and HMAC-enforcing Verifier. All 10,004 unique traces were stored and scored. Four synthetic escalations produced four cited verdicts. A seven-second Hunter pause recovered. A separate restart initially missed one escalation, motivating the offset fix. After that fix a mid-burst Hunter restart completed all four in 4.41 seconds. The final replay after the cache fix completed in 2.80 seconds. See [Phase 0](PHASE_0.md) for setup and earlier measurements.

Go tests, focused Python tests, Compose configuration validation and native Chrome export verification passed. Docker was unavailable. Container startup, cold-start budget, full CI for the recent commits, and sustained multi-node testing remain unverified. These laptop checks establish local integration only.

## Remaining work

- **Phase 0.5 · NEEDS DEPLOYMENT.** Keep GitHub visibility unchanged as requested. Historical environment files may expose credentials. No deployed credentials were rotated or tested. Service owners must rotate and revoke them first. History cleanup requires explicit approval and coordinated ref handling. Verify remote LFS objects in a clean clone before declaring migration complete.
- **Production validation · NEEDS DEPLOYMENT.** Distributed DDL, real staging secrets, tenant separation, sustained load, failover, autoscaling and recovery on multiple nodes remain open.
- **Partially implemented areas.** Finish search snapshots (1), Sigma sequences and curated labeled benchmarks (4), evidence calibration and feedback (7), actual counterfactual tests (8), response approvals and rollback (9), external anchoring and unified audit ledger (10), identity and end-to-end tenant isolation (11), retention and DLQ replay (12), and containerized playground verification and broader E2E coverage (13).
- **No new implementation in this pass.** Cloud and SaaS collectors and schema drift (2), endpoint flight recorder (3), Zeek, Suricata, JA4 and opt-in packet capture (5), and scheduled intelligence feeds with yield scoring (6). Existing assets and gate decisions are listed in Phase 0. Keep privileged capture disabled pending authorization.
