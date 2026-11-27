# Round-2 measurement summary

Source identifier (manifest v2): `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`; Git HEAD `999571a50815edf57624ec02d87456bc9b40c2d1` plus the dirty worktree in `git_status.txt`.

Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.

## A. Authorization-enabled replay cost

Timer boundary: one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation.

Throughput denominators: data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time.

Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM during a timed replay (reset before each trial), including the resident fixture and DAG.

| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| data-only-chain-10000 | legacy-compat | 10000 | 0 | 5 | 428.319 | 427.420-451.182 | 2.37 | 23347.1 | 10000 | 0 | 23652 |
| data-only-chain-100000 | legacy-compat | 100000 | 0 | 5 | 4371.122 | 4369.004-4372.656 | 0.03 | 22877.4 | 100000 | 0 | 191116 |
| data-only-dag8-10000 | legacy-compat | 10000 | 0 | 5 | 839.425 | 798.649-858.388 | 2.88 | 11912.9 | 10000 | 0 | 23688 |
| data-only-dag8-100000 | legacy-compat | 100000 | 0 | 5 | 60469.108 | 56109.732-68085.307 | 7.66 | 1653.7 | 100000 | 0 | 190676 |
| hb-chain-chain-10000 | legacy-compat | 10000 | 0 | 5 | 404.855 | 403.978-406.683 | 0.26 | 24700.2 | 10000 | 0 | 20916 |
| hb-chain-chain-100000 | legacy-compat | 100000 | 0 | 5 | 4083.108 | 4080.031-4086.909 | 0.08 | 24491.1 | 100000 | 0 | 167852 |
| policy-chain-10000 | enforced | 10000 | 23 | 5 | 425.135 | 422.693-437.605 | 1.38 | 23521.9 | 5625 | 4375 | 22628 |
| policy-chain-100000 | enforced | 100000 | 23 | 5 | 4257.010 | 4253.871-4337.194 | 0.86 | 23490.7 | 56250 | 43750 | 177600 |
| policy-dag8-10000 | enforced | 10000 | 23 | 5 | 449.622 | 444.841-490.860 | 4.26 | 22240.9 | 5625 | 4375 | 22680 |
| policy-dag8-100000 | enforced | 100000 | 23 | 5 | 9270.842 | 8810.490-9452.463 | 3.03 | 10786.5 | 56250 | 43750 | 177644 |

Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. They measure the total additional integration work (control events, TrustView, credential verification, epochs, gate) together with the different CRDT work caused by denied events; they do not isolate the cost of the gate and say nothing about other systems.

| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain |
|---:|---|---:|---:|---:|---:|---:|
| 10000 | chain | 425.135 | 428.319 | 0.993 | 404.855 | 1.050 |
| 10000 | dag8 | 449.622 | 839.425 | 0.536 |  |  |
| 100000 | chain | 4257.010 | 4371.122 | 0.974 | 4083.108 | 1.043 |
| 100000 | dag8 | 9270.842 | 60469.108 | 0.153 |  |  |

- `bench_replay_crosscheck_10000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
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

Scenario 1 (no partition, DATA-only, legacy-compat): 3000 events, 6000 messages, 2589940 bytes, replicas agree (digest `5e82f902fe0ca3a8`); in-process times 12 ms exchange, 371 ms replay of three replicas.

## C. Audit cost (persistent audited replay vs. audit disabled)

Timer boundary: one replay call on a built in-memory DAG: replay_full_with_config (disabled) or replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG construction and all verification are outside the timer.

Each trial is a fresh process; audited trials write to a new directory with the real `AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; afterwards the chain, the record count and `semantic_verify` (Verified) are checked.

Fixture: 1024 DATA + 23 control events, enforced mode, 576 applied / 448 skipped.

| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 5 | 44.624 | 44.428-45.601 | 0 | 0 | 0 |
| audited | 5 | 832.064 | 808.569-892.604 | 1027 | 433047 | 434114 |

Median overhead 787.440 ms per audited run of 1027 records (766.7 us and 421.7 segment bytes per record). A run records every decision of the full history, so recording after every batch costs the sum of the history sizes at each recording; this single run does not establish long-term storage bounds.

- CLI `cli_audit_record.log`: `OK: wrote one audit run (event_set=5062d43962038546f08ebc93b057b859050fcdef37b3abc1f118e1314dcab3ed authority=515ab71d3d64a99f05640656210a286203953389f91e047f4e3785f0b5f0b93c mode=enforced rules=equack-replay-v3 ops=1047 state=285ee620aa4e8b86b526dae9980cbe680fa56b5c38becf8e3975730c7c716f48)`
- CLI `cli_audit_verify.log`: `OK: latest run @seq 1 matches replay of the current history`

