# JISA measurement summary (replay rules v4)

Source identifier (manifest v3): `decd1ebcaea246f022dea6ff12cdb4441987d708d446c261d82823d0c3daf55c`; Git HEAD `621f1b812a4bb3affd9b43453ee83c75dffbde10` plus the dirty worktree in `git_status.txt`.

Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.

## A. Authorization-enabled replay cost

Timer boundary: one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation.

Throughput denominators: data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time.

Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM during a timed replay (reset before each trial), including the resident fixture and DAG.

| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all-authorized-chain-10000 | enforced | 10000 | 20 | 5 | 360.093 | 358.545-361.503 | 0.34 | 27770.6 | 10000 | 0 | 24492 |
| all-authorized-chain-100000 | enforced | 100000 | 20 | 5 | 3650.071 | 3647.333-3650.865 | 0.04 | 27396.7 | 100000 | 0 | 190844 |
| all-authorized-chain-20000 | enforced | 20000 | 20 | 5 | 723.243 | 721.923-725.209 | 0.18 | 27653.2 | 20000 | 0 | 43696 |
| all-authorized-chain-200000 | enforced | 200000 | 20 | 5 | 8202.000 | 7858.043-8332.735 | 2.48 | 24384.3 | 200000 | 0 | 376228 |
| all-authorized-chain-50000 | enforced | 50000 | 20 | 5 | 1820.231 | 1818.842-1821.515 | 0.06 | 27469.0 | 50000 | 0 | 97196 |
| all-authorized-dag8-10000 | enforced | 10000 | 20 | 5 | 367.590 | 367.066-368.144 | 0.11 | 27204.2 | 10000 | 0 | 24492 |
| all-authorized-dag8-100000 | enforced | 100000 | 20 | 5 | 3710.065 | 3699.776-3739.618 | 0.44 | 26953.7 | 100000 | 0 | 190932 |
| all-authorized-dag8-20000 | enforced | 20000 | 20 | 5 | 723.501 | 722.702-723.905 | 0.06 | 27643.4 | 20000 | 0 | 44296 |
| all-authorized-dag8-200000 | enforced | 200000 | 20 | 5 | 7906.517 | 7674.344-8243.744 | 2.85 | 25295.6 | 200000 | 0 | 377524 |
| all-authorized-dag8-50000 | enforced | 50000 | 20 | 5 | 1840.923 | 1837.329-1844.310 | 0.14 | 27160.3 | 50000 | 0 | 97056 |
| data-only-chain-10000 | legacy-compat | 10000 | 0 | 5 | 355.753 | 355.092-356.184 | 0.14 | 28109.4 | 10000 | 0 | 23964 |
| data-only-chain-100000 | legacy-compat | 100000 | 0 | 5 | 3611.324 | 3573.870-3635.375 | 0.64 | 27690.7 | 100000 | 0 | 189608 |
| data-only-chain-20000 | legacy-compat | 20000 | 0 | 5 | 734.137 | 731.884-736.800 | 0.28 | 27242.9 | 20000 | 0 | 43552 |
| data-only-chain-200000 | legacy-compat | 200000 | 0 | 5 | 7864.070 | 7358.935-8013.932 | 3.32 | 25432.1 | 200000 | 0 | 374792 |
| data-only-chain-50000 | legacy-compat | 50000 | 0 | 5 | 1790.296 | 1789.201-1791.837 | 0.06 | 27928.3 | 50000 | 0 | 97360 |
| data-only-dag8-10000 | legacy-compat | 10000 | 0 | 5 | 383.259 | 382.625-383.640 | 0.10 | 26092.0 | 10000 | 0 | 24064 |
| data-only-dag8-100000 | legacy-compat | 100000 | 0 | 5 | 3622.126 | 3612.645-3775.612 | 1.88 | 27608.1 | 100000 | 0 | 190476 |
| data-only-dag8-20000 | legacy-compat | 20000 | 0 | 5 | 737.991 | 737.565-740.486 | 0.18 | 27100.6 | 20000 | 0 | 44000 |
| data-only-dag8-200000 | legacy-compat | 200000 | 0 | 5 | 7465.702 | 7242.486-8141.776 | 4.88 | 26789.2 | 200000 | 0 | 376764 |
| data-only-dag8-50000 | legacy-compat | 50000 | 0 | 5 | 1900.260 | 1899.246-1901.064 | 0.04 | 26312.2 | 50000 | 0 | 97428 |
| hb-chain-chain-10000 | legacy-compat | 10000 | 0 | 5 | 361.141 | 359.983-364.382 | 0.46 | 27690.0 | 10000 | 0 | 21316 |
| hb-chain-chain-100000 | legacy-compat | 100000 | 0 | 5 | 3633.706 | 3563.578-3941.033 | 4.45 | 27520.1 | 100000 | 0 | 164904 |
| hb-chain-chain-20000 | legacy-compat | 20000 | 0 | 5 | 704.391 | 704.246-707.088 | 0.17 | 28393.3 | 20000 | 0 | 38588 |
| hb-chain-chain-200000 | legacy-compat | 200000 | 0 | 5 | 7294.276 | 7271.824-7599.589 | 1.92 | 27418.8 | 200000 | 0 | 326076 |
| hb-chain-chain-50000 | legacy-compat | 50000 | 0 | 5 | 1757.211 | 1756.350-1762.476 | 0.16 | 28454.2 | 50000 | 0 | 84352 |
| policy-chain-10000 | enforced | 10000 | 23 | 5 | 358.668 | 357.668-361.532 | 0.41 | 27880.9 | 5625 | 4375 | 23904 |
| policy-chain-100000 | enforced | 100000 | 23 | 5 | 3614.688 | 3611.404-3620.426 | 0.09 | 27664.9 | 56250 | 43750 | 186140 |
| policy-chain-20000 | enforced | 20000 | 23 | 5 | 718.048 | 715.986-718.414 | 0.14 | 27853.3 | 11250 | 8750 | 43252 |
| policy-chain-200000 | enforced | 200000 | 23 | 5 | 7335.221 | 7327.707-7584.349 | 1.50 | 27265.7 | 112500 | 87500 | 368332 |
| policy-chain-50000 | enforced | 50000 | 23 | 5 | 1813.809 | 1812.265-1816.950 | 0.10 | 27566.3 | 28125 | 21875 | 95068 |
| policy-dag8-10000 | enforced | 10000 | 23 | 5 | 358.913 | 358.425-361.146 | 0.34 | 27861.9 | 5625 | 4375 | 23980 |
| policy-dag8-100000 | enforced | 100000 | 23 | 5 | 3801.346 | 3713.079-3861.986 | 1.46 | 26306.5 | 56250 | 43750 | 186124 |
| policy-dag8-20000 | enforced | 20000 | 23 | 5 | 723.622 | 722.001-725.599 | 0.20 | 27638.7 | 11250 | 8750 | 43612 |
| policy-dag8-200000 | enforced | 200000 | 23 | 5 | 8109.633 | 7574.869-8434.932 | 3.95 | 24662.0 | 112500 | 87500 | 368360 |
| policy-dag8-50000 | enforced | 50000 | 23 | 5 | 1820.499 | 1789.771-1866.257 | 1.55 | 27465.0 | 28125 | 21875 | 95104 |

Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. They measure the total additional integration work (control events, TrustView, credential verification, epochs, gate) together with the different CRDT work caused by denied events; they do not isolate the cost of the gate and say nothing about other systems.

| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain | all-authorized ms | all-authorized/DATA-only |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 10000 | chain | 358.668 | 355.753 | 1.008 | 361.141 | 0.993 | 360.093 | 1.012 |
| 10000 | dag8 | 358.913 | 383.259 | 0.936 |  |  | 367.590 | 0.959 |
| 20000 | chain | 718.048 | 734.137 | 0.978 | 704.391 | 1.019 | 723.243 | 0.985 |
| 20000 | dag8 | 723.622 | 737.991 | 0.981 |  |  | 723.501 | 0.980 |
| 50000 | chain | 1813.809 | 1790.296 | 1.013 | 1757.211 | 1.032 | 1820.231 | 1.017 |
| 50000 | dag8 | 1820.499 | 1900.260 | 0.958 |  |  | 1840.923 | 0.969 |
| 100000 | chain | 3614.688 | 3611.324 | 1.001 | 3633.706 | 0.995 | 3650.071 | 1.011 |
| 100000 | dag8 | 3801.346 | 3622.126 | 1.049 |  |  | 3710.065 | 1.024 |
| 200000 | chain | 7335.221 | 7864.070 | 0.933 | 7294.276 | 1.006 | 8202.000 | 1.043 |
| 200000 | dag8 | 8109.633 | 7465.702 | 1.086 |  |  | 7906.517 | 1.059 |

Growth with size: the factor divides each median by the median at the smallest size of the same kind and shape; the size factor is the ratio of DATA events. Peak RSS per event divides the peak RSS of the replay process (fixture and DAG included) by all events of the fixture.

| kind | shape | DATA | median ms | min-max ms | growth | size factor | us/event | peak RSS kB | RSS bytes/event | skipped % |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| policy | chain | 10000 | 358.668 | 357.668-361.532 | 1.00 | 1.00 | 35.78 | 23904 | 2442 | 43.75 |
| policy | chain | 20000 | 718.048 | 715.986-718.414 | 2.00 | 2.00 | 35.86 | 43252 | 2212 | 43.75 |
| policy | chain | 50000 | 1813.809 | 1812.265-1816.950 | 5.06 | 5.00 | 36.26 | 95068 | 1946 | 43.75 |
| policy | chain | 100000 | 3614.688 | 3611.404-3620.426 | 10.08 | 10.00 | 36.14 | 186140 | 1906 | 43.75 |
| policy | chain | 200000 | 7335.221 | 7327.707-7584.349 | 20.45 | 20.00 | 36.67 | 368332 | 1886 | 43.75 |
| policy | dag8 | 10000 | 358.913 | 358.425-361.146 | 1.00 | 1.00 | 35.81 | 23980 | 2450 | 43.75 |
| policy | dag8 | 20000 | 723.622 | 722.001-725.599 | 2.02 | 2.00 | 36.14 | 43612 | 2230 | 43.75 |
| policy | dag8 | 50000 | 1820.499 | 1789.771-1866.257 | 5.07 | 5.00 | 36.39 | 95104 | 1947 | 43.75 |
| policy | dag8 | 100000 | 3801.346 | 3713.079-3861.986 | 10.59 | 10.00 | 38.00 | 186124 | 1905 | 43.75 |
| policy | dag8 | 200000 | 8109.633 | 7574.869-8434.932 | 22.59 | 20.00 | 40.54 | 368360 | 1886 | 43.75 |
| all-authorized | chain | 10000 | 360.093 | 358.545-361.503 | 1.00 | 1.00 | 35.94 | 24492 | 2503 | 0.00 |
| all-authorized | chain | 20000 | 723.243 | 721.923-725.209 | 2.01 | 2.00 | 36.13 | 43696 | 2235 | 0.00 |
| all-authorized | chain | 50000 | 1820.231 | 1818.842-1821.515 | 5.05 | 5.00 | 36.39 | 97196 | 1990 | 0.00 |
| all-authorized | chain | 100000 | 3650.071 | 3647.333-3650.865 | 10.14 | 10.00 | 36.49 | 190844 | 1954 | 0.00 |
| all-authorized | chain | 200000 | 8202.000 | 7858.043-8332.735 | 22.78 | 20.00 | 41.01 | 376228 | 1926 | 0.00 |
| all-authorized | dag8 | 10000 | 367.590 | 367.066-368.144 | 1.00 | 1.00 | 36.69 | 24492 | 2503 | 0.00 |
| all-authorized | dag8 | 20000 | 723.501 | 722.702-723.905 | 1.97 | 2.00 | 36.14 | 44296 | 2266 | 0.00 |
| all-authorized | dag8 | 50000 | 1840.923 | 1837.329-1844.310 | 5.01 | 5.00 | 36.80 | 97056 | 1987 | 0.00 |
| all-authorized | dag8 | 100000 | 3710.065 | 3699.776-3739.618 | 10.09 | 10.00 | 37.09 | 190932 | 1955 | 0.00 |
| all-authorized | dag8 | 200000 | 7906.517 | 7674.344-8243.744 | 21.51 | 20.00 | 39.53 | 377524 | 1933 | 0.00 |
| data-only | chain | 10000 | 355.753 | 355.092-356.184 | 1.00 | 1.00 | 35.58 | 23964 | 2454 | 0.00 |
| data-only | chain | 20000 | 734.137 | 731.884-736.800 | 2.06 | 2.00 | 36.71 | 43552 | 2230 | 0.00 |
| data-only | chain | 50000 | 1790.296 | 1789.201-1791.837 | 5.03 | 5.00 | 35.81 | 97360 | 1994 | 0.00 |
| data-only | chain | 100000 | 3611.324 | 3573.870-3635.375 | 10.15 | 10.00 | 36.11 | 189608 | 1942 | 0.00 |
| data-only | chain | 200000 | 7864.070 | 7358.935-8013.932 | 22.11 | 20.00 | 39.32 | 374792 | 1919 | 0.00 |
| data-only | dag8 | 10000 | 383.259 | 382.625-383.640 | 1.00 | 1.00 | 38.33 | 24064 | 2464 | 0.00 |
| data-only | dag8 | 20000 | 737.991 | 737.565-740.486 | 1.93 | 2.00 | 36.90 | 44000 | 2253 | 0.00 |
| data-only | dag8 | 50000 | 1900.260 | 1899.246-1901.064 | 4.96 | 5.00 | 38.01 | 97428 | 1995 | 0.00 |
| data-only | dag8 | 100000 | 3622.126 | 3612.645-3775.612 | 9.45 | 10.00 | 36.22 | 190476 | 1950 | 0.00 |
| data-only | dag8 | 200000 | 7465.702 | 7242.486-8141.776 | 19.48 | 20.00 | 37.33 | 376764 | 1929 | 0.00 |
| hb-chain | chain | 10000 | 361.141 | 359.983-364.382 | 1.00 | 1.00 | 36.11 | 21316 | 2183 | 0.00 |
| hb-chain | chain | 20000 | 704.391 | 704.246-707.088 | 1.95 | 2.00 | 35.22 | 38588 | 1976 | 0.00 |
| hb-chain | chain | 50000 | 1757.211 | 1756.350-1762.476 | 4.87 | 5.00 | 35.14 | 84352 | 1728 | 0.00 |
| hb-chain | chain | 100000 | 3633.706 | 3563.578-3941.033 | 10.06 | 10.00 | 36.34 | 164904 | 1689 | 0.00 |
| hb-chain | chain | 200000 | 7294.276 | 7271.824-7599.589 | 20.20 | 20.00 | 36.47 | 326076 | 1670 | 0.00 |

- `bench_replay_crosscheck_10000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_100000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_20000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_200000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).
- `bench_replay_crosscheck_50000.csv`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).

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

Scenario 1 (no partition, DATA-only, legacy-compat): 3000 events, 6000 messages, 2589940 bytes, replicas agree (digest `5e82f902fe0ca3a8`); in-process times 12 ms exchange, 321 ms replay of three replicas.

## C. Audit cost (persistent audited replay vs. audit disabled)

Timer boundary: one replay call on a built in-memory DAG: replay_full_with_config (disabled) or replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG construction and all verification are outside the timer.

Each trial is a fresh process; audited trials write to a new directory with the real `AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; afterwards the chain, the record count and `semantic_verify` (Verified) are checked.

Fixture: 1024 DATA + 23 control events, enforced mode, 576 applied / 448 skipped.

| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 5 | 40.785 | 38.576-41.225 | 0 | 0 | 0 |
| audited | 5 | 710.027 | 656.719-730.956 | 1027 | 433179 | 434249 |

Median overhead 669.242 ms per audited run of 1027 records (651.6 us and 421.8 segment bytes per record). A run records every decision of the full history, so recording after every batch costs the sum of the history sizes at each recording; this single run does not establish long-term storage bounds.

- CLI `cli_audit_record.log`: `OK: wrote one audit run (event_set=5062d43962038546f08ebc93b057b859050fcdef37b3abc1f118e1314dcab3ed authority=515ab71d3d64a99f05640656210a286203953389f91e047f4e3785f0b5f0b93c mode=enforced rules=equack-replay-v4 ops=1047 state=285ee620aa4e8b86b526dae9980cbe680fa56b5c38becf8e3975730c7c716f48)`
- CLI `cli_audit_verify.log`: `OK: latest run @seq 1 matches replay of the current history`

