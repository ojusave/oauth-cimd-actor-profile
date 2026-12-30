# CIMD Actor Profile experiment: local run report

**Date:** 2026-12-30 (Pacific time)  
**Status:** Public run report accompanying [OAuth issue #160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160). Not conformance certification, an independent implementation, or WG adoption.  
**Proposal:** Ojus Milind Save, [OAuth issue #160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160).  
**Run attribution:** Local experiment prepared for the proposal author. Author-side experimental evidence, not an independent implementation or independent verification by a third party.

## Result in brief

Three fresh runs, each with three separate loopback authorization server instances, completed 12/12 observations. The complete published npm package `oidc-provider@9.16.4` resolved a synthetic Client ID Metadata Document (CIMD), accepted a client without a statically configured registration, completed its native authorization code flow with PKCE and authenticated the client using `private_key_jwt`. The library issued JWT access tokens and each token's signature, issuer and audience were verified with `jose@6.3.1`.

A narrow experimental claim hook applied the proposed Actor Profile rule to that native flow. With an independently configured synthetic delegation basis, it produced `act.iss` equal to the accepting AS issuer and `act.sub` equal to the CIMD URL. Two distinct AS instances accepted the same URL and emitted different issuer-scoped actor pairs. With no delegation basis, an otherwise valid authorization-code flow did not emit `act`. Native client credentials also had no `act`.

This is executable feasibility evidence for Section 4.2, rather than a second independently implemented Actor Profile. It does not prove that the separate actor-token processing rules in Section 5.3.1 are implemented, or that the clarification was adopted.

## 1. Related implementation reports

Ilja Radusch reported his server behavior and the scope-related ambiguity to the editor on [Actor Profile issue #31](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/31). The editor specifically identified a wording ambiguity and opened [#32](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/pull/32). Ilja provided follow-up measurements and later a per-vector report, separating live captures from cases inferred from code. The editor's [closure explanation](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/pull/32#issuecomment-7293395484) says #32 was superseded because its change was already on main at `a64f157`, not that the PR itself merged. The current checked editor source, line 610, preserves the substance of the scope-independent issuance rule.

Two documented run records:
- [November 15 bacs-oauth-server](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/blob/main/interop/bacs-oauth-server-8c61947c/RUN.md)
- [December 16 bacs-oauth-server](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/blob/main/interop/bacs-oauth-server-269757e4/RUN.md)

This report records library behavior and isolates the proposed interpretation for editor review.

## 2. Run metadata

| Field | Value |
|---|---|
| Implementation tested | Full oidc-provider npm distribution, not a copied client validation excerpt |
| Repository | https://github.com/panva/node-oidc-provider |
| Version | oidc-provider 9.16.4 (exact dependency and integrity locked in package-lock.json); jose 6.3.1 |
| Runtime | Node v24.24.0; npm 11.21.3; Linux x86_64 |
| Date | 2026-12-30, Pacific |
| Mode | New local experimental fixture; comparable in reporting style to Mode A, but **not a Mode A run of the APS corpus/verifier** |
| Who ran it | Local assisted execution for Ojus Save; proposal author-side |
| Registration state | Every AS used clients: [], registration disabled, fresh process-local in-memory provider instance; native CIMD resolver fetched the one fixture document |
| Draft target | [draft-ietf-oauth-actor-profile-00](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-actor-profile-00); current editor source pinned at `ed2e2f60019cf092100a4f953d3035ffa34dada9`, blob `370692a407d682fa5919c3d63e1dd64b0502d179` |
| CIMD revision | [draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03), 2026-11-02. The library feature acknowledges draft-03. |
| Corpus examined, not executed | [APS conformance suite](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11), main commit `b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11`; Git tree `8dbcd90d3b11b2eaeac4d65c269b4fc8441a5bf6` |
| Suspected defective existing vectors | None identified; existing scope differs from this question |
| Independence | Author-produced; third-party library is real but the new profile hook and fixtures are ours, not authored or independently validated by its maintainers |

The lab's [run-report instructions](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/blob/b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11/docs/RUN-REPORT.md) distinguish execution mode from independence. This report follows its metadata fields without claiming that the corpus ran.

## 3. Experiment boundaries

- The OAuth endpoints were actual loopback HTTP servers from the unmodified provider package, using its built-in authorization-code and client-credentials grants. Authorization code issuance, PKCE verification, JWT client assertion verification, and JWT issuance were native. No custom grant is included in the delivered experiment.
- The client has an HTTPS URL identifier and an embedded synthetic public JWK. The provider's documented fetch hook returns a single fixed in-memory JSON fixture for that URL. Native CIMD resolution and metadata/client acceptance run, but transport, TLS, DNS, server-side request filtering, and remote metadata availability are **not tested**. The fetch hook intentionally handles no arbitrary URL; no production service is contacted. Library warnings about development adapter, default TTLs and fetch protection are retained in the logs.
- A test-only local interaction completes login and consent for one fixed fictitious account. An explicit fixture policy supplies the independent delegation basis for the specified client/subject on AS-A and AS-B; the third AS lacks the basis. The hook attaches the proposed claim only on an authorization-code access token with that basis. This is not a production login UI, delegation-policy implementation, general token exchange implementation, or production deployment.
- No OAuth request presents an actor_token. The library generates and validates the authorization code and client assertion as usual; the run tests the authorization-code path, not Section 5.3.1 actor-credential processing.
- The same CIMD URL and client key are used across the two AS instances, with separate AS signing keys and distinct issuers. The run demonstrates logical namespace separation under the straightforward AS-issuer case; it does not implement tenant-scoped namespace handling, client/subject collisions, or explicit cross-issuer association.
- Raw access tokens, authorization codes, cookies, and private keys are never printed or saved. Only verified claim subsets, test observations, counts, exact command output and dependency lock are included. Synthetic access tokens are not valid at any real resource.

## 4. Per-vector results

| Lab ID | Scenario | Actual observed behavior | Repetitions | Existing analogue |
|---|---|---|---|---|
| LAB-NATIVE-01 | Native client_credentials, no delegated subject | HTTP 200, signature verified, sub and client_id were the CIMD URL; act absent | 3/3 | CC-01 |
| LAB-CIMD-01 | Native authorization_code, accepted CIMD client, explicit fixture delegation basis, no prior registration | HTTP 200, signature verified, subject retained; act = (AS-A issuer, CIMD URL) | 3/3 | AC-01 covers registration-based issuance; new feature is CIMD resolution without stored registration |
| LAB-CIMD-02 | Same URL and basis, separate AS-B | HTTP 200, signature verified, subject retained and act = (AS-B issuer, same CIMD URL); pair differs from AS-A | 3/3 | No explicit cross-AS CIMD case found |
| LAB-POLICY-01 | Native authorization_code, accepted CIMD client, no independent delegation basis | HTTP 200, signature verified, subject differs from client_id, act absent | 3/3 | AC-04/AC-05-noreq concept; control, not a new general rule |

Each run configured zero pre-registered clients, and each AS performed one fixture metadata fetch. In each fresh run AS-A recorded five native CIMD client acceptances (including client credentials); AS-B and AS-no-basis each recorded four. Those counts show native resolver/acceptance activity, not separate implementations. There was one synthetic login, consent and authorization-code access-token claim hook invocation per AS. All 12 access token signatures verified; six contained an actor pair, six did not. No invalid credentials were submitted.

### Example from final retained run, repetition 1

| | AS-A | AS-B |
|---|---|---|
| iss (AS issuer) | http://127.0.0.1:35299 | http://127.0.0.1:41223 |
| act.iss | http://127.0.0.1:35299 | http://127.0.0.1:41223 |
| act.sub | https://client.example.invalid/metadata.json | https://client.example.invalid/metadata.json |
| top-level sub | synthetic-delegating-user | synthetic-delegating-user |
| verified JWT | yes | yes |

Ephemeral ports, keys, codes and assertion IDs change between runs. The expected relationship, not byte-identical tokens, is the invariant.

## 5. Duplicate conformance case check (read-only)

Reviewed the complete 2,075-entry recursive main tree (not truncated); matched all three Actor Profile candidate directories and inspected their vectors.json and CANDIDATE.md. The original family has 15 listed vectors; the editor's-copy family has 38. The required-delegation family has 15 grouped runs and three malformed-input tests, not 15 independent OAuth observations. The relevant candidate files are pinned by these Git blobs:

| Candidate | vectors.json blob | Finding |
|---|---|---|
| [Original](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11/candidates/aeoess-oauth-actor-profile) | 215382cbd105b55914321c9ed61517492d66cac7 | AC-01 covers unique pre-registration basis; CC-01 is already native baseline |
| [Editor's copy](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11/candidates/aeoess-oauth-actor-profile-editors-copy) | b0f1f687a40e1d12d50e94a7324ab85b9f5cf1c2 | AC-01, AC-02/03, AC-04, AC-05-noreq, AC-06/07, CC-01/02; generic derivation and no-basis controls already covered |
| [Required delegation](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/b2f2aab835cc61b1c9622f71c9b9b3d58ad4bf11/candidates/aeoess-oauth-actor-profile-required-delegation) | 529d91d2b738c176b47fa79ee187ede17468b98e | Required delegation on authorization code, refusal controls, timing differences; don't add generic denial cases |

None of those reviewed files explicitly represents the CIMD acceptance-without-prior-registration or same metadata URL across two issuing ASs. Editor's-copy candidate explicitly addresses JWT access token issuance *outside Token Exchange*. The two bacs-oauth-server reports use existing registered-client cases, not an explicit CIMD vector.

GitHub issue and PR searches in both the corpus and draft repositories for CIMD, "Client ID Metadata Document", "metadata URL", and "client metadata" found no directly matching proposed CIMD case. The draft search for "client metadata" returned #31, #35 and #146; those concern implementation feedback, owner recall metadata, and profile metadata, respectively. The corpus code search for CIMD returned no result; no CIMD-named file was in the recursive tree. This is a bounded search, not proof of global absence, and does not cover private branches, all comments, every working-group discussion or unindexed artifacts.

**Recommendation:** only propose the specific CIMD delta after the editor confirms the reading:
- CIMD identity under an independent delegation basis, without prior registration, emits the accepting AS namespace and metadata URL.
- Two-AS comparison using the same accepted metadata URL does not equate issuer-scoped pairs.

Keep CC-01 and the no-basis observation as controls in our run report; do not submit them as new conformance cases. Avoid duplicating existing rejection or refresh cases. The experiment does not show whether the current checker can represent an unregistered CIMD client; discuss schema expectations with the corpus maintainer before writing a vector PR. No upstream checks were invoked and no new conformance verdict is claimed.

## 6. Specification patch

The accompanying `CIMD-Actor-Profile.patch` adds a CIMD draft reference and two short paragraphs, with no new actor source or security exception:
- Section 4.2: treating an AS that accepts the identifier and validates the metadata as the registering AS for actor-pair derivation, while preserving the namespace exceptions and the requirement for an independent delegation basis.
- Section 5.3.1: clarifies how the registered-client and public-key terminology applies in the CIMD case; the assertion must still identify that validated client, verify under the appropriate key, and pass all remaining policy checks.

Section 4.2 is directly exercised in the fixture; Section 5.3.1 is proposed from the earlier cross-specification analysis and is **not tested** as an actor credential path. Successful native client authentication does not turn into authorization to act. Both paragraphs are proposed for editor review; Section 5.3.1 can be considered separately. The CIMD reference is listed under normative references because the proposed conditional verification text depends on the CIMD processing rules; the editor may prefer a different reference classification. The patch is verified against the pinned upstream blob by git hash-object, git apply --check, patch application, and git diff --check. It has not been rendered through the IETF publication toolchain or reviewed by a draft editor.

## 7. Reproduction and logs

From the extracted experiment directory on a machine with Node 24 and npm:

```sh
npm ci --ignore-scripts
npm test --silent > run-stdout.log 2> run-stderr.log
```

Final captured exit status: **0**. No external OAuth server is needed. The installation may require package registry access; the actual run only uses loopback and an in-memory metadata document. `run-stdout.log` and `run-stderr.log` preserve the completed test command's output; `run-log.json` is the same JSON result extracted from stdout for comparison. The initial development-only custom grant experiment was superseded; only the real native authorization code experiment is included. `SHA256SUMS.txt` records the published experiment files.


## 8. Review status

[Issue #160](https://github.com/oauth-wg/draft-ietf-oauth-actor-profile/issues/160) requests the editor's interpretation. The patch here is proposed text, not a submitted specification PR. The candidate corpus was inspected for overlap, not executed; this experiment does not constitute a conformance finding.
