# Fixture configurations of run r2-final-1

Copied on 2026-11-21 after the run finished, from the fixture root that the
run used (outside the repository). The run itself recorded the generator
manifest and the SHA-256 of every file of the ten Part A fixtures in
`../A/fixtures/<case>.{manifest.json,sha256,gen.txt}`. This directory adds:

- `<case>/authority.toml`: the pinned configuration of every case. Its
  digest is `authority_digest` in the manifest and in `validation.json`.
- `audit-policy-chain-1024/manifest.json`: the generator manifest of the
  Part C fixture. The run did not copy it. Its BLAKE3 equals
  `manifest_blake3` in `../C/*.json`.
- `fixture_files.sha256`: SHA-256 of every fixture file at copy time. Each
  value equals `files_sha256` in the case's manifest (checked at copy time).

The large files (`ops.cbor` up to 43 MB, `expected.tsv`) are not copied.
`gen_policy_fixture` regenerates them deterministically with the arguments
in `../commands.log`, and the loader checks their BLAKE3 against the
manifest.
