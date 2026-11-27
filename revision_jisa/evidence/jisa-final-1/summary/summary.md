# JISA measurement summary (replay rules v4)

Source identifier (manifest v2): `032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b`; Git HEAD `999571a50815edf57624ec02d87456bc9b40c2d1` plus the dirty worktree in `git_status.txt`.

Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.

## A. Authorization-enabled replay cost

Timer boundary: one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation.

Throughput denominators: data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time.

Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM during a timed replay (reset before each trial), including the resident fixture and DAG.

| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| data-only-chain-10000 | legacy-compat | 10000 | 0 | 5 | 393.416 | 392.774-395.862 | 0.31 | 25418.4 | 10000 | 0 | 23748 |
| data-only-chain-100000 | legacy-compat | 100000 | 0 | 5 | 3731.716 | 3729.564-3736.297 | 0.07 | 26797.3 | 100000 | 0 | 191116 |
| data-only-dag8-10000 | legacy-compat | 10000 | 0 | 5 | 705.802 | 701.628-715.028 | 0.73 | 14168.3 | 10000 | 0 | 23676 |
| data-only-dag8-100000 | legacy-compat | 100000 | 0 | 5 | 55537.789 | 55378.750-55677.998 | 0.23 | 1800.6 | 100000 | 0 | 190756 |
| hb-chain-chain-10000 | legacy-compat | 10000 | 0 | 5 | 346.705 | 346.375-348.260 | 0.22 | 28843.0 | 10000 | 0 | 21016 |
| hb-chain-chain-100000 | legacy-compat | 100000 | 0 | 5 | 3506.406 | 3503.538-3535.641 | 0.38 | 28519.2 | 100000 | 0 | 167800 |
| policy-chain-10000 | enforced | 10000 | 23 | 5 | 372.150 | 371.535-372.692 | 0.12 | 26870.9 | 5625 | 4375 | 23104 |
| policy-chain-100000 | enforced | 100000 | 23 | 5 | 3694.592 | 3690.424-3753.788 | 0.73 | 27066.6 | 56250 | 43750 | 179248 |
| policy-dag8-10000 | enforced | 10000 | 23 | 5 | 389.711 | 389.117-390.336 | 0.13 | 25660.0 | 5625 | 4375 | 23072 |
| policy-dag8-100000 | enforced | 100000 | 23 | 5 | 8167.522 | 8148.338-8219.455 | 0.34 | 12243.6 | 56250 | 43750 | 180184 |

Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. They measure the total additional integration work (control events, TrustView, credential verification, epochs, gate) together with the different CRDT work caused by denied events; they do not isolate the cost of the gate and say nothing about other systems.

| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain |
|---:|---|---:|---:|---:|---:|---:|
| 10000 | chain | 372.150 | 393.416 | 0.946 | 346.705 | 1.073 |
| 10000 | dag8 | 389.711 | 705.802 | 0.552 |  |  |
| 100000 | chain | 3694.592 | 3731.716 | 0.990 | 3506.406 | 1.054 |
| 100000 | dag8 | 8167.522 | 55537.789 | 0.147 |  |  |

- `bench_replay_crosscheck_10000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_100000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).

## B. Three-node partition (in-process synchronization experiment)

Three `Dag` replicas in one process; a message is one event's canonical CBOR encoding. No network, no wall-clock partition; transfer counts describe event exchange only.

Enforced mode, configuration digest `f5da0c4bf14445a4c726a7cbb191b377ecd94ff651928c4434ece541c901c637`; 907 events (900 DATA, 7 control). Expected after healing: {'authorized': 600, 'revoked_cred': 300}.

| delivery order | partition msgs | partition bytes | heal msgs | heal bytes | applied | skipped | revoked_cred | state digest |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| forward | 401 | 173193 | 1001 | 430713 | 600 | 300 | 300 | `dd70f69f10c0d91a` |
| reverse | 401 | 173193 | 1001 | 430713 | 600 | 300 | 300 | `dd70f69f10c0d91a` |
| shuffled | 401 | 173193 | 1001 | 430713 | 600 | 300 | 300 | `dd70f69f10c0d91a` |

Local views before healing:

| node | events | DATA | applied | skipped | state digest |
|---|---:|---:|---:|---:|---|
| A | 607 | 600 | 600 | 0 | `df23a8d12292acd4` |
| B | 607 | 600 | 600 | 0 | `df23a8d12292acd4` |
| C | 506 | 500 | 500 | 0 | `516779152357cec5` |

Scenario 1 (no partition, DATA-only, legacy-compat): 3000 events, 6000 messages, 2589940 bytes, replicas agree (digest `5e82f902fe0ca3a8`); in-process times 12 ms exchange, 316 ms replay of three replicas.

## C. Audit cost (persistent audited replay vs. audit disabled)

Timer boundary: one replay call on a built in-memory DAG: replay_full_with_config (disabled) or replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG construction and all verification are outside the timer.

Each trial is a fresh process; audited trials write to a new directory with the real `AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; afterwards the chain, the record count and `semantic_verify` (Verified) are checked.

Fixture: 1024 DATA + 23 control events, enforced mode, 576 applied / 448 skipped.

| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 5 | 38.587 | 38.484-39.041 | 0 | 0 | 0 |
| audited | 5 | 902.097 | 823.905-925.518 | 1027 | 433179 | 434249 |

Median overhead 863.510 ms per audited run of 1027 records (840.8 us and 421.8 segment bytes per record). A run records every decision of the full history, so recording after every batch costs the sum of the history sizes at each recording; this single run does not establish long-term storage bounds.

- CLI `cli_audit_record.log`: `OK: wrote one audit run (event_set=5062d43962038546f08ebc93b057b859050fcdef37b3abc1f118e1314dcab3ed authority=515ab71d3d64a99f05640656210a286203953389f91e047f4e3785f0b5f0b93c mode=enforced rules=equack-replay-v4 ops=1047 state=285ee620aa4e8b86b526dae9980cbe680fa56b5c38becf8e3975730c7c716f48)`
- CLI `cli_audit_verify.log`: `OK: latest run @seq 1 matches replay of the current history`

