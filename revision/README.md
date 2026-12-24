# Files that tests and scripts use

The code and the scripts name the paths in this folder, so the files stay here.

| Path | Purpose |
|---|---|
| [`fixtures/`](fixtures/) | Signed events for five cases, K1 to K5, in which an event arrives late. Each case has the history before (`prefix.cbor`), the late event (`late.cbor`), and the expected decisions. `write_fgcs_fixtures` in [`fgcs_regressions.rs`](../crates/core/tests/fgcs_regressions.rs) writes these files. The command-line tests use copies of K2 and K4, and the [example for the audit log](../docs/audit.md#try-it) uses K2 |
| [`evidence/phase3/audit_lifecycle.sh`](evidence/phase3/audit_lifecycle.sh) | Records, verifies, and alters an audit log on the command line. [`run_traces.sh`](../revision_jisa/tools/run_traces.sh) calls it |
| [`evidence/duplicate_storm/`](evidence/duplicate_storm/DIAGNOSIS.md) | Explains the waiting time in the network test [`duplicate_storm.rs`](../crates/net/tests/duplicate_storm.rs), with measurements before and after the change |

The recorded results of the paper are in [`revision_jisa/evidence/`](../revision_jisa/evidence/).
