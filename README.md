# PQlibPEP

An experimental Rust prototype for post-quantum Polymorphic Encryption and Pseudonymisation (PQ-PEP), developed during an MSc internship at Radboud University.

Organisations may need to share records about the same person without using one identifier everywhere. This project investigates two tasks:

- **Pseudonym generation:** compute a stable pseudonym for the recipient's domain from an encrypted representation of the original identifier.
- **Associated-data transformation:** change who can decrypt an encrypted record, add fresh randomness, and preserve the original data.

This is a research prototype, **not a production-ready or security-validated PEP implementation**.

## How it works

| Role | Work performed |
| --- | --- |
| Source A | Derives PRF input vectors from the identifier, destination domain and epoch; encrypts the vectors and associated data. |
| Transcryptor T | Evaluates the PRF on encrypted vectors with TFHE; rekeys and rerandomises the RLWE attribute ciphertext. |
| Recipient B | Decrypts the output symbols, packs the pseudonym, and decrypts the associated data. |

The pseudonym calculation uses a depth-one LWR PRF with a clear PRF key held by T. TFHE protects the input vectors and output symbols during evaluation. SHAKE256 derives the input vectors from a versioned, length-prefixed encoding. The PRF key and TFHE decryption keys serve different purposes.

The independent associated-data path uses RLWE encryption and experimental proxy re-encryption through key switching. T adds a fresh encryption of zero under B's public key after rekeying.

A trusted offline setup prepares role-specific material. In the network experiment, T returns the encrypted response to A, which forwards it to B. B checks the synthetic test result against an offline reference and returns an acknowledgement.

## Scope and trust

- One trusted transcryptor; the baseline assumes T does not collude with users.
- A trusted central setup has access to secrets during provisioning. Separate role bundles do not provide distributed trust.
- T's RLWE rekey and B's secret key allow source-key recovery with the tested construction and parameters.
- T can test predictable identifiers if it obtains a clear pseudonym for comparison, because it holds the complete PRF key.
- The prototype generates a destination pseudonym from the original identifier. It does **not** directly convert existing local pseudonyms as n-PEP does.
- Custom TFHE and RLWE parameters and the adapted protocol still need security analysis. Functional tests do not prove confidentiality or unlinkability.
- The network experiment uses conventional TLS 1.3, not post-quantum TLS. Replay state is held in memory and is lost after a restart.

## Build and short checks

Use a current stable Rust toolchain and Cargo. Run commands from the repository root. The first build downloads and compiles dependencies; it takes longer than subsequent runs.

```sh
# Polynomial arithmetic checks; no TFHE dependency enabled.
cargo test --locked --test integration_ring --test negacyclic_mul --test round_trip_ntt

# Compile the complete prototype, tests and example.
cargo check --locked --tests --examples --features pep-role-lab

# Local end-to-end check with small, explicitly insecure toy parameters.
cargo test --locked --release --features pep-role-lab --test pep_api_test -- --nocapture --test-threads=1
```

The toy test exercises canonical input encoding, encrypted pseudonym generation, response checks and associated-data recovery. It is a functional demonstration, not a paper-profile benchmark. TFHE builds and evaluation can require substantial memory.

See [the demo guide](docs/DEMO.md) for a three-process exchange and presentation preparation. The lower-level `hybrid_pep_transaction_demo` example is also available, but the API test above demonstrates the domain-aware workflow.

## Recorded experiments

The local measurements and the final Docker transaction are separate experiments. The table identifies their sample counts; retained logs support the reported results.

| Measurement | Recorded result | Scope |
| --- | ---: | --- |
| Full local workflow | 48.070 s mean | Ten samples, setup excluded |
| Complete Docker exchange between three processes | 76.198 s | One paper-profile run on Docker Desktop for Windows, 13 December 2026 |
| Encrypted response for a 32-byte pseudonym | 27,273,050 bytes | Application response; framing and TLS excluded |
| Repeated RLWE transformation | Ten chains of ten hops | Correct data recovered after every hop |

The complete Docker transaction took **76.198 s in one run**. This timer starts before A prepares the request and stops after A receives B's verified acknowledgement. It excludes offline setup, compilation, process startup and bundle loading. T's internal processing took 74.721 s; the A–T exchange took 75.627 s and includes that processing. T loaded its bundle in 41.813 s before the transaction. These timers overlap and must not be added together.

B checked all 32 pseudonym bytes and all 256 attribute coefficients against the offline reference before returning `verified`. This is a functional correctness check for the synthetic record, not a proof of protocol security. A single transaction does not establish average network latency, timing variation or sustained throughput.

The local and network runs used different environments. Their timing difference does not isolate network overhead. A 32-byte pseudonym does not imply 256-bit security.

The final Docker run is retained in [benchmarks/results/network-paper-20261213.log](benchmarks/results/network-paper-20261213.log). The ten-sample local workflow measurements are in [benchmarks/results/pep_benchmark_20261029_191820.log](benchmarks/results/pep_benchmark_20261029_191820.log). Earlier network checks remain in [lab/NETWORK_EQUALITY_VALIDATION.txt](lab/NETWORK_EQUALITY_VALIDATION.txt) and describe different executions. Preserve each run's context when citing its results.

## Repeating benchmarks

Paper-profile benchmarks are explicitly ignored Rust tests. They are expensive and are not needed to demonstrate the workflow. Do not run them together or during a live presentation.

PowerShell launchers save each run under a unique name. Their `-SelfTest` option checks logging only; it does not run or validate cryptography.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_prf_scaling_benchmark.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_prf_scaling_benchmark.ps1 -OutputBytes 32
```

`-OutputBytes` accepts `16`, `32`, `64`, or `all`. The individual cases use separate setups when run separately; the combined sweep shares a setup. Each case uses a fixed input and ten measured evaluations. Consult the source and retained log for the exact timing boundaries. New logs are copied to `benchmarks/results/runs/`, which is ignored by Git; tracked report logs are preserved.

Other launchers are `scripts/run_pep_benchmark.ps1` and `scripts/run_rlwe_hop_noise_benchmark.ps1`. They also support `-SelfTest`.

## Repository map

| Path | Contents |
| --- | --- |
| `src/lib/core/pep.rs`, `pep_context.rs` | Domain-aware request and response workflow and input encoding |
| `src/lib/core/pep_roles.rs` | Offline provisioning and runtime role bundles |
| `src/lib/core/fast_lwr_prf*.rs` | PRF reference and encrypted evaluation paths |
| `src/lib/core/rlwe_pke.rs`, `rlwe_pre.rs` | Associated-data encryption and transformation |
| `src/lib/parameters.rs` | Shared experimental parameter profiles |
| `src/bin/pqpep_lab.rs` | Three-process executable |
| `lab/` | Docker Compose, certificate generation and network smoke check |
| `tests/`, `scripts/` | Functional checks and benchmark launchers |
| `archive/old_implementations/` | Earlier approaches, outside Cargo target discovery |

Some research modules and tests remain for comparison. The `experimental-linear-reshuffle` feature is historical arithmetic work; it does not implement secure domain pseudonym conversion.

## Literature

- [PEP: Polymorphic Encryption and Pseudonymisation in Identity Management and Medical Research](https://www.cs.ru.nl/B.Jacobs/PAPERS/naw5-2017-18-3-168.pdf).
- [libpep](https://github.com/NOLAI/libpep), the group-based n-PEP software reference.
- [Fast Homomorphic Evaluation of LWR-based PRFs](https://eprint.iacr.org/2024/665), the basis for the selected PRF; its analysis does not automatically cover this private-input adaptation.
- [TFHE: Fast Fully Homomorphic Encryption over the Torus](https://eprint.iacr.org/2018/421).

The report provides the full bibliography, design history, security discussion and experimental method.

## License

The package declares the Apache License 2.0; see [LICENSE](LICENSE).
