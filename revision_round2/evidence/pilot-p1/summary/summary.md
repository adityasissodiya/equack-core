# Round-2 measurement summary

**PILOT EVIDENCE: not a final measurement.**

Source identifier (manifest v2): `d741b346b979f4f34c195979c8078eb4fd84600dff367a13f45b7b15efdc34ef`; Git HEAD `999571a50815edf57624ec02d87456bc9b40c2d1` plus the dirty worktree in `git_status.txt`.

Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.

## A. Authorization-enabled replay cost

Timer boundary: one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation.

Throughput denominators: data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time.

Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM during a timed replay (reset before each trial), including the resident fixture and DAG.

| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| data-only-chain-10000 | legacy-compat | 10000 | 0 | 2 | 426.379 | 426.153-426.604 | 0.07 | 23453.3 | 10000 | 0 | 23644 |
| data-only-chain-1024 | legacy-compat | 1024 | 0 | 2 | 43.486 | 43.442-43.531 | 0.14 | 23547.5 | 1024 | 0 | 6024 |
| data-only-dag8-10000 | legacy-compat | 10000 | 0 | 2 | 756.072 | 754.756-757.388 | 0.25 | 13226.3 | 10000 | 0 | 23704 |
| data-only-dag8-1024 | legacy-compat | 1024 | 0 | 2 | 46.377 | 46.309-46.446 | 0.21 | 22079.7 | 1024 | 0 | 6024 |
| hb-chain-chain-10000 | legacy-compat | 10000 | 0 | 2 | 412.958 | 412.672-413.244 | 0.10 | 24215.5 | 10000 | 0 | 20896 |
| hb-chain-chain-1024 | legacy-compat | 1024 | 0 | 2 | 41.232 | 41.139-41.325 | 0.32 | 24835.1 | 1024 | 0 | 5648 |
| policy-chain-10000 | enforced | 10000 | 23 | 2 | 451.967 | 451.852-452.083 | 0.04 | 22125.5 | 5625 | 4375 | 22444 |
| policy-chain-1024 | enforced | 1024 | 23 | 2 | 45.398 | 45.395-45.401 | 0.01 | 22556.1 | 576 | 448 | 5968 |
| policy-dag8-10000 | enforced | 10000 | 23 | 2 | 445.616 | 445.430-445.802 | 0.06 | 22440.8 | 5625 | 4375 | 22536 |
| policy-dag8-1024 | enforced | 1024 | 23 | 2 | 46.556 | 46.472-46.641 | 0.26 | 21994.8 | 576 | 448 | 5980 |

Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. They measure the total additional integration work (control events, TrustView, credential verification, epochs, gate) together with the different CRDT work caused by denied events; they do not isolate the cost of the gate and say nothing about other systems.

| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain |
|---:|---|---:|---:|---:|---:|---:|
| 1024 | chain | 45.398 | 43.486 | 1.044 | 41.232 | 1.101 |
| 1024 | dag8 | 46.556 | 46.377 | 1.004 |  |  |
| 10000 | chain | 451.967 | 426.379 | 1.060 | 412.958 | 1.094 |
| 10000 | dag8 | 445.616 | 756.072 | 0.589 |  |  |

- `bench_replay_crosscheck_10000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_1024.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).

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

Scenario 1 (no partition, DATA-only, legacy-compat): 3000 events, 6000 messages, 2589940 bytes, replicas agree (digest `5e82f902fe0ca3a8`); in-process times 12 ms exchange, 375 ms replay of three replicas.

## C. Audit cost (persistent audited replay vs. audit disabled)

Timer boundary: one replay call on a built in-memory DAG: replay_full_with_config (disabled) or replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG construction and all verification are outside the timer.

Each trial is a fresh process; audited trials write to a new directory with the real `AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; afterwards the chain, the record count and `semantic_verify` (Verified) are checked.

Fixture: 1024 DATA + 23 control events, enforced mode, 576 applied / 448 skipped.

| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 2 | 45.233 | 44.673-45.793 | 0 | 0 | 0 |
| audited | 2 | 849.757 | 793.672-905.842 | 1027 | 433047 | 434114 |

Median overhead 804.524 ms per audited run of 1027 records (783.4 us and 421.7 segment bytes per record). A run records every decision of the full history, so recording after every batch costs the sum of the history sizes at each recording; this single run does not establish long-term storage bounds.

- CLI `cli_audit_record.log`: `OK: wrote one audit run (event_set=5062d43962038546f08ebc93b057b859050fcdef37b3abc1f118e1314dcab3ed authority=515ab71d3d64a99f05640656210a286203953389f91e047f4e3785f0b5f0b93c mode=enforced rules=equack-replay-v3 ops=1047 state=285ee620aa4e8b86b526dae9980cbe680fa56b5c38becf8e3975730c7c716f48)`
- CLI `cli_audit_verify.log`: `OK: latest run @seq 1 matches replay of the current history`

