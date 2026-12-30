# CIMD Actor Profile experiment

Reproducible local experiment accompanying [OAuth Working Group issue #160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160), regarding actor identifier derivation for clients identified using Client ID Metadata Documents (CIMD) without prior registration.

## Result

| Scenario | Observed result | Runs |
| --- | --- | --- |
| CIMD client with an explicit fixture delegation basis; no prior registration | AS-A issuer + CIMD URL | 3/3 |
| Same client URL at a second AS, with its own fixture basis | AS-B issuer + same CIMD URL; distinct pair | 3/3 |
| Authorization code grant without an independent delegation basis | act absent | 3/3 |
| Client credentials grant | act absent | 3/3 |

All 12 access-token signatures, issuers and audiences verified. See [run report](CIMD-Actor-Run-Report.md) and [captured observations](run-log.json).

## Reproduce locally

Requires Node 24 (observed 24.24.0) and npm. The lockfile pins oidc-provider 9.16.4 and jose 6.3.1.

```sh
npm ci --ignore-scripts
npm test --silent
```

All identities, keys and authorization state are fictional test fixtures. The driver runs loopback-only authorization servers, invokes native authorization-code and client-credentials grants, and verifies signed JWT claims. This is **not** production authentication or a complete Actor Profile implementation: native CIMD processing uses a fixed in-memory metadata response, and the delegation basis and claim hook are experimental. No real third-party server is contacted, no actor token is presented, and no tenant-specific namespace handling is tested. Ports vary; compare the relationship between the claims, not identical token bytes.

## Files

- [experiment.mjs](experiment.mjs) and package lock: local experiment.
- [CIMD-Actor-Run-Report.md](CIMD-Actor-Run-Report.md): provenance, observed behavior, limitations, duplicate-case review.
- [run-log.json](run-log.json), [stdout](run-stdout.log), [stderr](run-stderr.log): captured results, with the library's development warnings retained.
- [CIMD-Actor-Profile.patch](CIMD-Actor-Profile.patch): proposed changes to Sections 4.2 and 5.3.1, checked against the pinned editor source. Section 5.3.1 is an analytical text proposal, not a tested actor-token path.
- [SHA256SUMS.txt](SHA256SUMS.txt): hashes of the published files.

The proposal is under discussion. No working-group adoption, independent verification, or APS conformance is asserted.

## Follow-up comparison

The [direct versus AS-scoped CIMD identity experiment](identity-model/README.md) compares the two proposed identity models and separates actor identity from token issuer trust, delegation basis and authorized operation. It includes the source, captured results, updated spec patch and exact limitations. The original baseline remains pinned at the commit linked above.
