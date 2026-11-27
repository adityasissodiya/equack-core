# Round-2 measurement summary

**PILOT EVIDENCE: not a final measurement.**

Source identifier (manifest v2): `46fcb13b49c4ea82001b3581a6e0a93c70f6ac993971900fbb37834774fb28e7`; Git HEAD `999571a50815edf57624ec02d87456bc9b40c2d1` plus the dirty worktree in `git_status.txt`.

Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.

## A. Authorization-enabled replay cost

Timer boundary: one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation.

Throughput denominators: data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time.

Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM during a timed replay (reset before each trial), including the resident fixture and DAG.

| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| data-only-chain-100000 | legacy-compat | 100000 | 0 | 1 | 4391.806 | 4391.806-4391.806 | 0.00 | 22769.7 | 100000 | 0 | 184316 |
| data-only-dag8-100000 | legacy-compat | 100000 | 0 | 1 | 57304.311 | 57304.311-57304.311 | 0.00 | 1745.1 | 100000 | 0 | 184428 |
| hb-chain-chain-100000 | legacy-compat | 100000 | 0 | 1 | 4083.179 | 4083.179-4083.179 | 0.00 | 24490.7 | 100000 | 0 | 163160 |
| policy-chain-100000 | enforced | 100000 | 23 | 1 | 4286.458 | 4286.458-4286.458 | 0.00 | 23329.3 | 56250 | 43750 | 172512 |
| policy-dag8-100000 | enforced | 100000 | 23 | 1 | 9140.143 | 9140.143-9140.143 | 0.00 | 10940.7 | 56250 | 43750 | 172552 |

Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. They measure the total additional integration work (control events, TrustView, credential verification, epochs, gate) together with the different CRDT work caused by denied events; they do not isolate the cost of the gate and say nothing about other systems.

| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain |
|---:|---|---:|---:|---:|---:|---:|
| 100000 | chain | 4286.458 | 4391.806 | 0.976 | 4083.179 | 1.050 |
| 100000 | dag8 | 9140.143 | 57304.311 | 0.160 |  |  |

- `bench_replay_crosscheck_100000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).

## B. Three-node partition (in-process synchronization experiment)

Three `Dag` replicas in one process; a message is one event's canonical CBOR encoding. No network, no wall-clock partition; transfer counts describe event exchange only.

Enforced mode, configuration digest `f5da0c4bf14445a4c726a7cbb191b377ecd94ff651928c4434ece541c901c637`; 907 events (900 DATA, 7 control). Expected after healing: {'authorized': 650, 'revoked_cred': 250}.

| delivery order | partition msgs | partition bytes | heal msgs | heal bytes | applied | skipped | revoked_cred | state digest |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| forward | 401 | 173193 | 1001 | 430713 | 650 | 250 | 250 | `25afa36c9e9b3844` |
| reverse | 401 | 173193 | 1001 | 430713 | 650 | 250 | 250 | `25afa36c9e9b3844` |
| shuffled | 401 | 173193 | 1001 | 430713 | 650 | 250 | 250 | `25afa36c9e9b3844` |

Local views before healing:

| node | events | DATA | applied | skipped | state digest |
|---|---:|---:|---:|---:|---|
| A | 607 | 600 | 600 | 0 | `df23a8d12292acd4` |
| B | 607 | 600 | 600 | 0 | `df23a8d12292acd4` |
| C | 506 | 500 | 500 | 0 | `516779152357cec5` |

Scenario 1 (no partition, DATA-only, legacy-compat): 3000 events, 6000 messages, 2589940 bytes, replicas agree (digest `5e82f902fe0ca3a8`); in-process times 13 ms exchange, 409 ms replay of three replicas.

## C. Audit cost (persistent audited replay vs. audit disabled)

Timer boundary: one replay call on a built in-memory DAG: replay_full_with_config (disabled) or replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG construction and all verification are outside the timer.

Each trial is a fresh process; audited trials write to a new directory with the real `AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; afterwards the chain, the record count and `semantic_verify` (Verified) are checked.

Fixture: 1024 DATA + 23 control events, enforced mode, 576 applied / 448 skipped.

| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 1 | 47.759 | 47.759-47.759 | 0 | 0 | 0 |
| audited | 1 | 767.879 | 767.879-767.879 | 1027 | 433047 | 434114 |

Median overhead 720.120 ms per audited run of 1027 records (701.2 us and 421.7 segment bytes per record). A run records every decision of the full history, so recording after every batch costs the sum of the history sizes at each recording; this single run does not establish long-term storage bounds.

- CLI `cli_audit_record.log`: `OK: wrote one audit run (event_set=5062d43962038546f08ebc93b057b859050fcdef37b3abc1f118e1314dcab3ed authority=515ab71d3d64a99f05640656210a286203953389f91e047f4e3785f0b5f0b93c mode=enforced rules=equack-replay-v3 ops=1047 state=285ee620aa4e8b86b526dae9980cbe680fa56b5c38becf8e3975730c7c716f48)`
- CLI `cli_audit_verify.log`: `OK: latest run @seq 1 matches replay of the current history`

