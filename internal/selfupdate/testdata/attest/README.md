Recorded for `attest_test.go` (offline verification of a real attestation):

- `v1.0.25.2-p11-pqvolt-linux-amd64.json`: the GitHub attestations API answer
  (`GET /repos/pqvolt/pqvolt/attestations/sha256:594c68eb…bd0c`) for
  `pqvolt-linux-amd64` of release v1.0.25.2-p11 (built by
  `.github/workflows/release.yml@refs/tags/v1.0.25.2-p11`, commit a6e3fe58…).
  `bundle_url` and `initiator` dropped.
- `trusted_root.json`: the Sigstore public-good trusted root, fetched through
  TUF with sigstore-go on 2026-12-11.

A recorded bundle keeps verifying offline: its certificate is checked at the
transparency-log time, not today's.
