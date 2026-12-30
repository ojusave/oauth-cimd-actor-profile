# CIMD actor identity: direct vs AS-scoped

Follow-up to [#160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160) and [PR #161](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/pull/161). The original experiment remains [pinned here](https://github.com/ojusave/oauth-cimd-actor-profile/tree/820686ccab1681980222b1b71a8c41239595d1bf).

Two questions came up in the Dec 30 OAuth WG discussion. Karl McGuinness proposed using the CIMD client identifier URL as both actor claims when representing the client directly, while retaining an AS namespace for locally assigned actor identities. Thomas Madaras asked whether a service can distinguish delegation relationships when two trusted authorization servers recognize the same client and only one has established the relevant delegation. This run compares the original AS-scoped approach with Karl's direct representation, and tests the specific delegation and operation-scope distinction separately from issuer and namespace trust.

## Run

From the repository root (Node 24.24.0, oidc-provider 9.16.4, jose 6.3.1):

```sh
npm ci --ignore-scripts
CIMD_RESULTS_FILE=identity-model/results.json node identity-model/compare.mjs > identity-model/stdout.log 2> identity-model/stderr.log
npm test --silent
```

`compare.mjs` starts fresh loopback-only AS fixtures per model, uses native CIMD client processing, authorization code + PKCE, private_key_jwt, client credentials and JWT issuance. Each metadata fetch returns the same fixed document from memory. There is no preregistered client. The two actor claims and the presence of an independent delegation basis are controlled by the experimental issuance hook. The receiver policy is an illustrative fixture, not an Actor Profile implementation in oidc-provider. All keys, clients, user and scopes are synthetic; no third-party endpoint is contacted. The receiver selects a trusted issuer/key configuration independently from the actor claim and validates the access token against it.

## Results (3 repetitions)

All **30 issued access tokens** verified against their own issuer, audience and signing key. There were **6 pair comparisons** and **72 receiver policy decisions** (24 decisions per repetition). All assertions passed. The original experiment was also rerun: 12/12 observations passed; see the baseline recheck logs. These counts are observations across repeated fixtures, not a count of independent products or conformance cases.

| Observation | Direct CIMD | AS-scoped |
| --- | --- | --- |
| Same client at A and B, both with delegation basis | Equal actor pair (URL, URL); distinct token issuers | Different actor pairs (AS issuer, URL); distinct token issuers |
| Both issuers trusted for namespace and delegation, both authorize read | A accepted, B accepted | A accepted, B accepted |
| B trusted for identity but not delegation | A accepted, B not accepted | A accepted, B not accepted |
| B not trusted for actor namespace | A accepted, B not accepted | A accepted, B not accepted |
| B not configured as a token issuer | A accepted, B not accepted | A accepted, B not accepted |
| Both issuers trusted, only A has a delegation basis | A accepted; other token has no actor claim | A accepted; other token has no actor claim |
| Both issuers trusted and establish actors, A authorizes read, other authorizes status only | Equal actor pairs; A accepted and other not accepted for read | Different actor pairs; A accepted and other not accepted for read |
| Native client credentials (control) | No actor claim | No actor claim |

Each observation was repeated three times. For the last operation case the two genuinely issued JWTs carry `lab:read` and `lab:status` respectively. The receiver models permission for `lab:read`; the distinction is not inferred from the actor pair. A token without an actor claim in the optional-profile flow is not a delegated request, rather than necessarily an invalid OAuth token.

The direct representation removes the *identifier* difference from the two-issuer CIMD comparison without making the tokens or delegation relationships equivalent. It is feasible to keep token provenance through the top-level token issuer and assess authority separately. This does not establish universal resource server behavior. The AS-scoped comparison uses the original (AS issuer, CIMD URL) model; it does not test a separate locally allocated subject identifier or tenant-specific namespace allocation.

## Specification implications

The proposed [patch](actor-profile.patch) is against editor commit `ed2e2f60019cf092100a4f953d3035ffa34dada9`. It adds direct CIMD (URL, URL) representation in Section 4.2, preserves the existing locally assigned AS namespace rules, and separates identity from issuer and delegation trust. Section 5.3.1's registration and key checks are amended to cover accepted and validated CIMD metadata. Section 4.4 already specifies the contribution of a matching versus different actor pair to chain construction; chain behavior is an analytical consequence only, not a tested token exchange. CIMD reference, Markdown anchors and patch application were checked; full draft rendering was not available locally. The author described direct identity as an inclination, not a settled WG decision.

## Coverage and limits

Reviewed APS main `db8af3c2cbf0afebdb51244be1cffe045ff9334a`: its three Actor Profile candidate-vector files were unchanged from the original experiment review. No explicit CIMD direct-vs-AS-scoped two-issuer identity or operation authority case was found in those candidate vectors or CIMD issue searches. Generic no-basis and client credentials cases are controls already represented. The existing editor candidate assumes the AS issuer supplies the client namespace, so these fixtures are not submitted as passing that verifier or as upstream conformance vectors. The direct interpretation is not yet normative.

This is an author-side feasibility comparison. The issuer hook and receiver checks are experimental fixtures; the results are not independent implementation, production interoperability, complete AS/RS conformance, or WG adoption. Metadata uses a fixed in-memory response rather than remote HTTPS. The library's development-mode warnings are retained in raw logs. No actor_token is presented, and the Section 5.3.1 actor-credential path, token exchange, chain propagation, actual tenant allocation and metadata/key rotation are not tested.

- [Source](compare.mjs)
- [Normalized observations](results.json)
- [Raw stdout](stdout.log) and [stderr](stderr.log)
- [Original test recheck stdout](baseline-recheck-stdout.log) and [stderr](baseline-recheck-stderr.log)
- [Spec patch](actor-profile.patch)
- [SHA-256 manifest](SHA256SUMS.txt)
