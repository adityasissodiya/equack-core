# Outputs of the comparison with p2panda-auth and ECAC

These outputs from 8 December 2026 back Table 2 and Section 4.2 of the paper. The [comparison README](../../comparison/README.md) explains the method and the result.

| File | Produced by |
|---|---|
| [`comparison/p2panda_output.txt`](comparison/p2panda_output.txt) | `bash revision_jisa/comparison/p2panda/run.sh <new-file>` |
| [`comparison/ecac_enumeration.txt`](comparison/ecac_enumeration.txt) | `python3 -I revision_jisa/comparison/ecac/enumerate_algorithm2.py crates/cli/tests/fixtures/jisa_maintenance/trace.json` |
| [`environment.txt`](environment.txt) | Toolchains, and the SHA-256 hashes of inputs, scripts, and outputs |
| `git_head.txt`, `git_status.txt`, `source_manifest_v3.txt` | State of the repository at that time |

Both programs read the exported trace `trace.json` and contain no EQuack code. The later change of EQuack's source therefore does not affect them, and the hashes of the trace and the scripts are still the ones in `environment.txt`.

The last lines of `environment.txt` name test outputs of EQuack from the same day. A later run replaced them; the current ones are in [`jisa-round3-1/`](../jisa-round3-1/).
