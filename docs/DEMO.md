# Demonstrating PQlibPEP

Run commands from the repository root. Prepare and rehearse the demo before the presentation. Keep the report's recorded paper-profile results separate from a toy live demonstration.

## Local workflow

Requirements: a current stable Rust toolchain and enough memory for TFHE compilation and evaluation.

```sh
cargo test --locked --release --features pep-role-lab --test pep_api_test -- --nocapture --test-threads=1
```

This test uses small toy parameters. A prepares encrypted vectors and associated data, T processes the request, and B opens the response. The test compares the result with a clear reference. It is deterministic test code, not an example of production randomness or secure parameters.

## Three processes with Docker Compose

Requirements: Docker with Compose. The containers use Linux. Provision keys and certificates before the talk; provisioning may be expensive. The following commands deliberately select the toy profile. The default profile in Compose is `paper`.

On PowerShell:

```powershell
$env:PQPEP_PROFILE = 'toy'
docker compose -f lab/compose.yaml --profile setup build setup
docker compose -f lab/compose.yaml --profile setup run --rm setup
```

On a POSIX shell, replace the first line with `export PQPEP_PROFILE=toy`.

Provisioning writes private material under `lab/material/` and refuses to replace existing role bundles. If bundles already exist, reuse a known working set. To start over, move the entire material directory to a private backup before provisioning; do not mix keys or references from different setups. Never commit generated keys, certificates' private keys or bundles.

Start the listeners, wait for both `[READY]` messages, then send one record:

```sh
docker compose -f lab/compose.yaml up -d transcryptor recipient
docker compose -f lab/compose.yaml logs transcryptor recipient
docker compose -f lab/compose.yaml --profile send run --rm source
docker compose -f lab/compose.yaml logs recipient
```

Expected evidence: B reports exact equality of the PID and all attribute coefficients, and A receives the `verified` acknowledgement. A successful connection alone is not a successful correctness check. The toy payload has 64 coefficients; the paper profile uses 256.

```sh
docker compose -f lab/compose.yaml down
```

This stops the containers without deleting the mounted material. Certificates expire after 30 days. Rehearse with valid certificates and a consistent setup. The roles have no published host ports; all communication stays on the Compose network.

The Windows launcher `scripts/run_network_verified.ps1` automates startup, reference checks and delivery for an existing setup. It stops this Compose project before starting it again. The manual commands above make each step visible during rehearsal.

## Three processes without Docker

On Linux, with Python 3, OpenSSL and a POSIX shell:

```sh
cargo build --locked --release --features pep-role-lab --bin pqpep-lab
python3 lab/smoke_local.py --profile toy
```

The script creates fresh temporary material and tests a valid delivery, a wrong-identifier comparison and an unauthorised client certificate. It can take longer than the local API check. A failed run retains its directory for diagnosis; it contains private keys and must be kept private.

## Presentation checklist

- Record the Git commit used for the demo: `git rev-parse HEAD`.
- Build beforehand and run the exact demonstration once on the presentation machine.
- Keep an actual successful run log as a fallback; label it as a recording.
- Explain that A, T and B use separate keys, but share a trusted offline setup.
- State that the current design has one trusted T and no direct conversion between existing local pseudonyms.
- Use the report's benchmark numbers with their sample counts and timing exclusions.
- Do not interpret functional success as a security proof or the toy profile as a deployment profile.
