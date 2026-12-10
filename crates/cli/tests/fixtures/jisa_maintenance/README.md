# Two-issuer maintenance fixtures (JISA round 2)

Inputs of the Table 1 experiment. `ecac-core`'s `jisa_maintenance` test builds
them from fixed seeds (deterministic Ed25519 signatures), and
`stored_fixtures_match_builder` checks in every normal run that the stored
bytes equal a fresh build. Regenerate with:

    cargo test --locked -p ecac-core --test jisa_maintenance -- --ignored write_jisa_maintenance_fixtures

## Files

| File | Origin | Content |
|---|---|---|
| `expected.tsv` | handwritten, frozen 2026-12-08 before the first run | expected decision and reason per history and write |
| `authority.toml` | generated | Table 1 rights, built from `AuthorityConfig::empty()` |
| `common.cbor` | generated | common events: IK-M, IK-C, SL-M1, SL-C1, C1, C2, G1, Gc, W1, W2, Wc |
| `withdrawal.cbor` | generated | R1 (operator; parent W1) |
| `reopening.cbor` | generated | G3 (manufacturer, cites C1; parent R1), W4 (parent G3) |
| `issuer_status.cbor` | generated | SL-M2 (manufacturer status list, version 2, C1's bit set; parents W1, W2, Wc) |
| `concurrent_regrant.cbor` | generated | G2 (manufacturer, cites C1; parent W1), W3 (parent G2); Figure 6 only |
| `labels.tsv` | generated | label, op id, author, part, kind, parent labels |
| `trace.json` | generated | logical trace for the system comparison (actors and rights, events with parents and details, histories with their write queries) |

Each `.cbor` file is a CBOR array of signed events (`Vec<Op>`), loadable with
`ecac-cli op-append`.

## Parties and rights

- manufacturer: publishes its own issuer evidence; grants on its own credentials; no revoke right.
- contractor: publishes its own issuer evidence only.
- operator: grants on either issuer's credentials; may revoke.
- engineer (writes `mv:c1:param1`) and engineer2 (writes `mv:c1:param2`): no control rights.

C1 (manufacturer -> engineer) and C2 (contractor -> engineer2) both have role
`editor`, scope `{mech}`, window [1000, 1000000) ms and status index 3 in their
issuer's own list.

## Histories

| History | Parts |
|---|---|
| `common` | common |
| `common+R1` | common, withdrawal |
| `common+R1+G3+W4` | common, withdrawal, reopening |
| `common+status` | common, issuer_status |
| `figure6` | common, withdrawal, concurrent_regrant, reopening |
| `common+R1+G2+W3` | common, withdrawal, concurrent_regrant |

The first four are the frozen table of the implementation brief; `figure6`
adds G2 and W3 so that Figure 6 has an executed counterpart, and
`common+R1+G2+W3` isolates the concurrent re-grant (its rows in
`expected.tsv` were added after the first run of the others, before their own).

## Tests that use these files

- `cargo test --locked -p ecac-core --test jisa_maintenance -- --nocapture`
- `cargo test --locked -p ecac-cli --features audit --test jisa_maintenance_audit -- --nocapture`
