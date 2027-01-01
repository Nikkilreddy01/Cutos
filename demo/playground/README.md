# Local incident replay

From a checkout with Git LFS objects present, run the following commands.

```sh
shasum -a 256 -c agents/models.sha256
docker compose -f docker-compose.playground.yml up
```

Open [the local viewer](http://127.0.0.1:8790). Select a stage to inspect the model perturbations, evidence, review and fixed dry-run plan for the documentation IP. The input consists of four inert log lines. No attack or containment request is sent. The stack uses isolated credentials and single-node tables without replication or retention. Keep this profile separate from real telemetry. The viewer has no login and is bound to loopback.

![Four stages of a local replay](replay.png)

[Watch the recorded walkthrough](replay.webm)

Save the printed export digest separately from the downloaded JSON. Verify on any machine with Python 3 and a trusted copy of the verifier.

```sh
python3 scripts/security/verify_chain_of_custody.py --bundle incident.json --root "$SAVED_DIGEST"
```

This checks export integrity since download. The export digest does not attest to the integrity of the database before export. The Verifier reports absent upstream anchors separately.

For another bounded burst, run the following command in a second terminal. It polls ClickHouse for unique traces and fails on missing citations or a changed escalation count. Each run uses a unique hostname so Hunter can retain its normal deduplication window.

```sh
docker compose -f docker-compose.playground.yml run --rm --no-deps viewer python replay.py --count 10000
```

To remove the disposable playground including keys and data, run `docker compose -f docker-compose.playground.yml down -v`. The native browser test uses `playwright-core`, a `CHROMIUM` binary and a writable `OUTPUT_DIR`. Set `RECORD=1` with Playwright's video dependency installed to capture the walkthrough.

## Reproducible exports

Download the Markdown timeline for a readable account of the four stages. Keep the JSON evidence and save the Merkle root independently. The Markdown references the JSON digest. Editing the Markdown does not change that digest.

With PyArrow installed, freeze the exported projection as Parquet and verify it again. The destination must be a new file. Each exported record includes the Triage model version and a SHA-256 digest of the ordered hashes of loaded Sigma rule files. Keep the corresponding released artifacts separately.

```sh
python3 scripts/security/verify_chain_of_custody.py --bundle incident.json --root "$SAVED_DIGEST" --parquet incident.parquet
python3 scripts/security/verify_chain_of_custody.py --bundle incident.parquet --root "$SAVED_DIGEST"
```

An optional archive operation requires a current boto3 SDK, an approved retention policy and a versioned S3 bucket with Object Lock enabled. Only add both `--lock-bucket` and `--lock-days` to the creation command when authorized. COMPLIANCE retention is irreversible until expiry. The operation requires a new key, requests a SHA-256 checksum and checks the returned version's retention and checksum. A failed confirmation can leave a locked object in place. Inspect the exact version before retrying.
