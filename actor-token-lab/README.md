# Section 5.3.1: CIMD client assertion as actor credential

Follow-up to [issue #160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160) and [PR #161](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/pull/161); complements the [identity comparison](../identity-model/README.md), which did not present an actor_token. This is an author-side feasibility experiment, not a claim that a stock library implements Actor Profile. It uses the terminology and checks in the [editor's source pinned at ed2e2f6, Section 5.3.1](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/blob/ed2e2f60019cf092100a4f953d3035ffa34dada9/draft-ietf-oauth-actor-profile.md#L509-L528), and the CIMD clarification proposed in PR #161 head `f224c66e72430cf9bf57be89d0a88cbaf481ed56`. The direct URL/URL identity rule is proposed, not adopted.

## Results (December 30, 2026)

Three repetitions with new loopback providers and fresh assertions, using Node 24.24.0, oidc-provider 9.16.4 and jose 6.3.1. Each case passed in all three runs. A fresh native authorization-code/PKCE subject access token was issued and verified for each of the four provider fixtures per repetition. **24 exchange observations: 12 signature-, issuer- and audience-verified delegated JWTs, 12 expected rejections without an access token, and 12 native subject JWTs verified. Six successful exchanges used no preconfigured client; the CIMD client was resolved from the accepted metadata.**

| Client / case | Expected and observed | Repetitions |
| --- | --- | ---: |
| Preconfigured client, same assertion in both roles (control) | HTTP 200; reused native authentication; AS namespace actor pair | 3/3 |
| Preconfigured client, separate assertion (control) | HTTP 200; native client assertion verifier called for actor evidence; AS namespace actor pair | 3/3 |
| CIMD client, same assertion in both roles | HTTP 200; native authentication reused; direct URL/URL actor pair | 3/3 |
| CIMD client, separate actor assertion | HTTP 200; separate assertion validated by native verifier using accepted client keystore; direct URL/URL actor pair | 3/3 |
| CIMD client, unrelated synthetic actor signing key (validation control) | HTTP 400; `invalid_request`; native authentication entered grant but separate assertion verification failed | 3/3 |
| CIMD client, unrelated synthetic authentication signing key (validation control) | HTTP 401; `invalid_client`; extension handler never entered | 3/3 |
| CIMD client, valid assertion but actor credential disallowed by fixture policy | HTTP 400; `invalid_request`; no delegated token | 3/3 |
| CIMD client, valid actor credential but no separately authorized delegation | HTTP 400; `actor_unauthorized`; no delegated token | 3/3 |

All output actors had the expected pair, token issuer, subject, client and scope. The CIMD fixtures used an empty preconfigured client list, disabled client registration, and accepted the fixed metadata document through native library processing. The key thumbprint from accepted client metadata was compared to the expected synthetic key. In the registration controls no metadata lookup occurred. The dual-role case reused the client authentication in the same request: there is no claim that replaying an assertion across two distinct requests is allowed. The separate-credential case calls the library's own pinned internal `jwt_client_auth` verifier against its accepted client keystore, then restores request context; it does not replace metadata or signature verification with hand-rolled cryptography.

## Implementation boundary

The library's [documented custom grant API](https://github.com/panva/node-oidc-provider/blob/v9.16.4/docs/README.md#custom-grant-types) supplies real HTTP token endpoint handling, CIMD resolution and metadata validation, client authentication before the extension runs, grant eligibility, native authentication assertion validation, and signed JWT issuance. The custom grant supplies the narrow actor-token classification, same-assertion reuse decision, separate-assertion adapter and error mapping, independent fixture actor and delegation policies, local subject acceptance, actor identifier construction and claim insertion. Subject JWT verification uses jose. The model only allows a fixed synthetic subject and resource from its own native authorization-code grant. The actor policy and delegation rules are deliberately separate. The internal verifier import is version-specific, needs the pinned library, and is not a recommended production extension API. The library requires JTI on its client assertions, so this is not a test of every RFC 7523 permitted input. No live third-party system, production traffic, remote HTTPS document, key rotation, chain propagation, sender constraint, or full RFC 8693/profile conformance tested. Never deploy this fixture. Local development notices and warnings are retained; the custom fetch returns the one fixed in-memory response and contacts no network host. All tokens are synthetic and no raw JWT or private key is recorded.

## Duplicate check before implementation

As of December 30, 2026, searches of OAuth working group open/closed issues and PRs for CIMD/client ID metadata and client assertion actor tokens found #160/#161 and adjacent generic token exchange discussion, not a competing matching CIMD actor credential experiment. [Ilja's interop report #31](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/31) and his mailing-list clarification do not test actor_token. The three APS actor-profile candidate families at [pinned main db8af3c](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/db8af3c2cbf0afebdb51244be1cffe045ff9334a/candidates), checked against the untruncated 2,077-entry repository tree and their run reports, exclude token exchange. The general no-delegation, client-credentials and validation checks are controls, not novel generic cases.

Adjacent implementations/test suites are real and should not be duplicated or discounted: [Authelia #863](https://github.com/authelia/oauth2-provider/pull/863) concerns CIMD authentication and adjacent exchange ownership; [Better Auth #12439](https://github.com/better-auth/better-auth/pull/12439) uses access tokens as the actor credential; [Rust OAuth2-server #396](https://github.com/ianlintner/rust-oauth2-server/pull/396) has separate CIMD and actor-token test suites; [IBM ContextForge](https://github.com/IBM/mcp-context-forge/blob/336b7f350acc61550cbad85779355df455d55fa8/tests/integration/test_token_exchange_mock_upstream.py#L503-L520) signs a client assertion for actor_token against a mocked AS, not native CIMD resolution in that integration test; [oidc-provider custom-grant tests](https://github.com/panva/node-oidc-provider/blob/189b5b9aa9096e71ec83276af93c40f20bbbd5e3/test/custom_grants/grant_implementations.test.js) cover generic exchange and assertion grants, not CIMD-specific actor assertions. Other servers examined included Keycloak, Authelia, ToolHive and Giant Swarm mcp-oauth; none of the reviewed stock paths demonstrated Section 5.3.1's exact CIMD client assertion actor-token combination. This is bounded by the reviewed sources, not a claim of first implementation globally.

## Reproduce locally

From the evidence repository root, with the existing lockfile and Node 24.24.0, run `npm ci --ignore-scripts`, then:

```sh
CIMD_ACTOR_TOKEN_RESULTS=actor-token-lab/results.json node actor-token-lab/compare.mjs > actor-token-lab/stdout.log 2> actor-token-lab/stderr.log
```

- [Local fixture](compare.mjs)
- [Structured observations](results.json)
- [Raw stdout](stdout.log) and [stderr](stderr.log)
- [SHA-256 manifest](SHA256SUMS.txt)

The recorded outputs are from the final three-repetition run. Dynamic loopback ports vary; public fixture keys are generated afresh for each script invocation. No upstream conformance vector, spec merge or additional third-party implementation is claimed by this experiment.
