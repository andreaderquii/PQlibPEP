# Benchmark evidence

These are the original logs, moved without editing their contents. Historical
absolute paths and launch commands printed inside them describe those recorded
runs; they are evidence, not current instructions. Use the root README to rerun.

| File | Meaning |
| --- | --- |
| `network-paper-20261213.log` | Final Docker paper-profile transaction: one run, 76.198 s preparation-to-acknowledgement; includes exact PID and attribute comparisons |
| `pep_benchmark_20261029_191820.log` | Local primitive/API costs |
| `pep_prf_scaling_output.txt` | Original combined 16/32/64-byte sweep; preserve the power-condition caveat |
| `pep_prf_scaling_16_output.txt` | Dedicated 16-byte repeat |
| `pep_prf_scaling_32_output.txt` | Dedicated 32-byte repeat |
| `rlwe_hop_noise_output.txt` | Local RLWE multi-hop/noise diagnostic |

The PRF, RLWE and local API logs are local measurements. `network-paper-20261213.log` separately records a Docker transaction. The report uses
its stated session selections; relocation does not change sample provenance.
Subsequent launcher runs save unique project copies under `runs/`, which is ignored by Git. They do not overwrite the tracked report logs. Authoritative logs and raw stdout/stderr are retained in the per-run directory printed by each launcher.
