# CIMD actor identity, authority through exchange, and grant migration

2026-12-30. Follow-up to the Actor Profile WG discussion and #160 / PR #161. This is a controlled, author-run feasibility experiment, not an independent implementation report, an interoperability certification, or evidence of adoption.

## Question

If two trusted ASs represent the same CIMD client directly but authorize different operations, does the distinction survive token exchange? Also, does direct actor representation depend on private-key client authentication, and can already-issued refresh grants keep their original actor identity after the issuance policy changes?

## Reproduce

From the root of this repository, using Node 24.24.0:

```sh
npm ci --ignore-scripts
CIMD_EXCHANGE_RESULTS=cross-issuer-exchange/results.json node cross-issuer-exchange/compare.mjs
```

Dependencies are locked: oidc-provider 9.16.4 and jose 6.3.1. Three repetitions are built into the executable. Exit 0 means all assertions passed. The captured run is in results.json and stdout.log; stdout.log also contains default-TTL notices; stderr.log contains expected development-only warnings. Issuers use ephemeral loopback ports, so the precise port numbers and signatures vary. All subjects, authorization servers, keys, and metadata are synthetic. No real OAuth service is contacted. Raw credentials, assertions, and tokens are not retained in the report.

## Results

| Case | Expected and observed per repetition | 3 runs |
| --- | --- | --- |
| AS A original input | HTTP 200; signed JWT with direct URL/URL actor, lab:read | 3/3 |
| AS B original input | HTTP 200; same actor pair, different token issuer, lab:status | 3/3 |
| A -> exchange AS, read | HTTP 200; signed output, new token issuer, same actor, lab:read | 3/3 |
| B -> exchange AS, status | HTTP 200; signed output, new token issuer, same actor, lab:status | 3/3 |
| A -> exchange AS, status | HTTP 400 invalid_scope; no access token | 3/3 |
| B -> exchange AS, read | HTTP 400 invalid_scope; no access token | 3/3 |
| Public CIMD client, independent delegation basis | HTTP 200; signed JWT with direct URL/URL actor; auth method none, PKCE, no client assertion | 3/3 |
| Public CIMD client, no independent delegation basis | HTTP 200; ordinary signed JWT with no act; auth method none, PKCE | 3/3 |
| Existing grant under AS-scoped policy | HTTP 200, signed JWT and refresh token, AS-scoped actor | 3/3 |
| Existing grant refreshed after change to direct policy | HTTP 200, signed JWT and refresh token, original AS-scoped actor unchanged | 3/3 |
| New grant after change to direct policy | HTTP 200, signed JWT and refresh token, direct actor | 3/3 |

Total: 33 observations; 27 signed access JWTs verified; 12 exchange requests (6 issued, 6 expected scope denials); 6 public-client observations; 9 migration observations.

## Interpretation and limits

The third AS has a fixed explicit trust configuration for both source ASs, including signing keys, expected audience, source scope and local subject/actor mapping. The output uses the exchange AS as token issuer. The actor pair is retained unchanged for the one-level continuation; the authorized scope remains distinct. The original issuer is visible in the exchange AS audit record, not implicitly recoverable from the output pair or issuer. Equal actor identifiers therefore do not establish equal authority or provenance.

The public-client fixture uses the library's native CIMD metadata resolution, authorization-code grant and S256 PKCE, with no signed client assertion. The fixture separately controls whether a delegation basis exists. Metadata acceptance or PKCE does not independently prove delegation or possession of a client key. The nondelegated control issues an ordinary token, not an Actor Profile token.

Refresh uses the real library authorization-code and refresh-token grants; the test application stores the one-level actor claim against the original grant ID. Changing the policy for future grants does not rewrite the stored actor pair. This demonstrates feasibility for a one-level chain, not a complete migration deployment, receiver reconciliation, or arbitrary nested actor-chain implementation.

Native library functionality: CIMD loading, authorization-code and refresh grants, PKCE, confidential-client JWT assertion authentication, public-client method none, token issuance and signing. Custom application hooks: actor representation, the independent delegation fixture, continuation policy, fixed source trust and scope, and grant-associated actor storage; token exchange is a custom registered grant, not stock oidc-provider behavior. The run exercises real HTTP token endpoints on loopback, but not real user consent, production deployments or actual cross-organization trust. No claims of support for the full draft or formal conformance.

## Relationship to other work

- The earlier identity-model experiment at commit 729a069911ba75e35735046543ee98c8707c33f1 covers the same actor pair, different issuers and receiver decisions, but not token exchange.
- The earlier actor-token-lab at commit 0401dcdc390c4c296f8575dc1c26eec09ef4a5d9 covers separate and reused client assertions under Section 5.3.1 with a same-AS input; it does not cover the third-party source issuer continuation or public client.
- Actor Profile issue #31 reports an independent AS-scoped implementation and refresh-chain retention. The present migration case specifically changes CIMD representation for new grants, and the exchange cases test distinct scope from two synthetic trusted issuers. No new general conformance issue is proposed. Related upstream issues #144, #147 and #148 cover token typing, interactive grants and presenter binding respectively; this does not attempt to resolve those issues.
- Related spec: draft-ietf-oauth-actor-profile editor source at ed2e2f60019cf092100a4f953d3035ffa34dada9 (Sections 4.2, 4.3, 4.4, 5.1/5.2, 7.2); draft-ietf-oauth-client-id-metadata-document-03 (client metadata and auth method none); RFC 8693 (token exchange, actor and scope semantics).

## Candidate clarification for discussion

When representing a CIMD client directly, the AS uses the Client Identifier URL in both act.iss and act.sub. Prefer that direct representation when the actor identity is the CIMD client itself; if an AS instead establishes a distinct locally assigned actor identity, it uses its own stable namespace under the existing rules. The representation does not change the independent requirements for delegation or authorization, and does not depend on whether the client is public or confidential. Public-client metadata acceptance and PKCE alone do not establish a delegation basis.

A change of representation does not migrate an existing grant's recorded actor chain. On refresh, the AS retains the original recorded chain or rejects the refresh, as already required by Section 7.2. Receivers must not equate two pairs just because act.sub matches; equivalence under a trusted mapping is separate from issuer trust and authorization. Suggested wording is not a WG decision.
