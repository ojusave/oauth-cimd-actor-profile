import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { writeFile } from 'node:fs/promises';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet } from 'jose';
import Provider from 'oidc-provider';

// Fictional fixtures, exclusively on loopback. Not a production login or
// delegation service. No third-party OAuth endpoints are contacted.
const CLIENT = 'https://client.example.invalid/metadata.json';
const CALLBACK = 'https://client.example.invalid/callback';
const RESOURCE = 'https://resource.example.invalid/actor-lab';
const SUBJECT = 'synthetic-delegating-user';
const SCOPE = 'lab:read';
const OTHER_SCOPE = 'lab:status';
const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const keypair = await generateKeyPair('RS256', { extractable: true });
const pub = { ...await exportJWK(keypair.publicKey), kid: 'fixture-client', use: 'sig', alg: 'RS256' };
const doc = {
  client_id: CLIENT, client_name: 'Synthetic client',
  grant_types: ['authorization_code', 'client_credentials'],
  response_types: ['code'], redirect_uris: [CALLBACK],
  token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: 'RS256',
  jwks: { keys: [pub] }, scope: 'openid ' + SCOPE + ' ' + OTHER_SCOPE,
};
const resourceConfig = { scope: SCOPE + ' ' + OTHER_SCOPE, audience: RESOURCE, accessTokenFormat: 'jwt', accessTokenTTL: 60, jwt: { sign: { alg: 'RS256' } } };

async function createAS(label, mode, allowDelegation, allowedScope = SCOPE) {
  const server = http.createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const issuer = 'http://127.0.0.1:' + server.address().port;
  const signingKey = await generateKeyPair('RS256', { extractable: true });
  const jwk = { ...await exportJWK(signingKey.privateKey), kid: label + '-as', use: 'sig', alg: 'RS256' };
  const observations = { metadataFetches: 0, nativeCimdClients: 0, actorClaimHookCalls: 0, fixtureLogin: 0, fixtureConsent: 0 };
  const provider = new Provider(issuer, {
    clients: [],
    jwks: { keys: [jwk] },
    cookies: { keys: [randomUUID(), randomUUID()] },
    scopes: ['openid', SCOPE, OTHER_SCOPE],
    findAccount: async (_ctx, id) => {
      assert.equal(id, SUBJECT);
      return { accountId: id, claims: async () => ({ sub: id }) };
    },
    interactions: { url: (_ctx, interaction) => '/fixture-interaction/' + interaction.uid },
    features: {
      registration: { enabled: false },
      devInteractions: { enabled: false },
      clientCredentials: { enabled: true },
      clientIdMetadataDocument: {
        enabled: true, ack: 'draft-03',
        allowFetch: async (_ctx, id) => id === CLIENT,
        allowClient: async (_ctx, client) => {
          if (client.clientId === CLIENT && client.clientIdMetadataDocument) {
            observations.nativeCimdClients++;
            return true;
          }
          return false;
        },
      },
      resourceIndicators: {
        enabled: true,
        getResourceServerInfo: async (_ctx, id) => {
          assert.equal(id, RESOURCE);
          return resourceConfig;
        },
      },
    },
    // Native CIMD resolution processes this HTTP-like response.
    // No DNS, real metadata fetch, TLS, or third-party service.
    fetch: async (url) => {
      assert.equal(String(url), CLIENT);
      observations.metadataFetches++;
      return new Response(JSON.stringify(doc), { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'max-age=60' } });
    },
    // Two alternative experimental actor-claim rules, not stock oidc-provider behavior. The
    // independent delegation basis is a fixed, explicitly trusted fixture
    // for this synthetic subject/client. No assertion alone establishes it.
    extraTokenClaims: async (ctx, token) => {
      if (ctx.oidc.params.grant_type !== 'authorization_code') return {};
      if (token.constructor.name !== 'AccessToken') return {};
      assert.equal(token.clientId, CLIENT);
      assert.equal(token.accountId, SUBJECT);
      assert.equal(ctx.oidc.client.clientIdMetadataDocument, true);
      observations.actorClaimHookCalls++;
      if (!allowDelegation) return {};
      assert.ok(['direct', 'as-scoped'].includes(mode));
      return { act: { iss: mode === 'direct' ? token.clientId : issuer, sub: token.clientId } };
    },
  });
  const callback = provider.callback();
  // Only this in-process test driver can invoke the synthetic interaction.
  // The random header is never logged, exposed, or accepted from an external host.
  const interactionSecret = randomUUID();
  server.on('request', async (req, res) => {
    if (!req.url.startsWith('/fixture-interaction/')) return callback(req, res);
    if (req.headers['x-fixture-secret'] !== interactionSecret || req.method !== 'GET') {
      res.statusCode = 403; return res.end();
    }
    try {
      const { prompt, params, session, grantId } = await provider.interactionDetails(req, res);
      assert.equal(params.client_id, CLIENT);
      assert.equal(params.redirect_uri, CALLBACK);
      if (prompt.name === 'login') {
        observations.fixtureLogin++;
        return await provider.interactionFinished(req, res, { login: { accountId: SUBJECT } }, { mergeWithLastSubmission: false });
      }
      assert.equal(prompt.name, 'consent');
      assert.equal(session.accountId, SUBJECT);
      observations.fixtureConsent++;
      const grant = grantId ? await provider.Grant.find(grantId) : new provider.Grant({ accountId: SUBJECT, clientId: CLIENT });
      if (prompt.details.missingOIDCScope) grant.addOIDCScope(prompt.details.missingOIDCScope.join(' '));
      for (const [resource, scopes] of Object.entries(prompt.details.missingResourceScopes ?? {})) {
        assert.equal(resource, RESOURCE);
        grant.addResourceScope(resource, scopes.join(' '));
      }
      return await provider.interactionFinished(req, res, { consent: { grantId: await grant.save() } }, { mergeWithLastSubmission: true });
    } catch (err) {
      console.error('fixture interaction failed:', err.message);
      res.statusCode = 500; res.end('fixture interaction failed');
    }
  });
  const publicJwk = { ...await exportJWK(signingKey.publicKey), kid: jwk.kid, use: 'sig', alg: 'RS256' };
  const keys = createLocalJWKSet({ keys: [publicJwk] });
  async function tokenRequest(grant, more = {}) {
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: pub.kid })
      .setIssuer(CLIENT).setSubject(CLIENT).setAudience(issuer)
      .setIssuedAt().setExpirationTime('60s').setJti(randomUUID())
      .sign(keypair.privateKey);
    const params = new URLSearchParams({
      grant_type: grant, client_id: CLIENT, client_assertion_type: ASSERTION_TYPE, client_assertion: assertion, ...more,
    });
    assert.equal(params.has('actor_token'), false);
    const res = await fetch(issuer + '/token', { method: 'POST', body: params });
    const body = await res.json();
    if (!res.ok) throw Error('token endpoint: ' + body.error + ': ' + body.error_description);
    const { payload } = await jwtVerify(body.access_token, keys, { issuer, audience: RESOURCE, algorithms: ['RS256'] });
    return { accessToken: body.access_token, observed: { status: res.status, signatureVerified: true, iss: payload.iss, sub: payload.sub, client_id: payload.client_id, ...(payload.act ? { act: payload.act } : {}), scope: payload.scope } };
  }
  async function authorizationCode() {
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const state = randomUUID();
    const params = new URLSearchParams({ client_id: CLIENT, redirect_uri: CALLBACK, response_type: 'code', scope: 'openid ' + allowedScope, resource: RESOURCE, state, code_challenge: challenge, code_challenge_method: 'S256' });
    let target = issuer + '/auth?' + params;
    const cookies = new Map();
    for (let step=0; step<12; step++) {
      assert.equal(new URL(target).origin, issuer);
      const res = await fetch(target, { redirect: 'manual', headers: { cookie: [...cookies].map(([k,v]) => k+'='+v).join('; '), 'x-fixture-secret': interactionSecret } });
      for (const line of res.headers.getSetCookie()) {
        const pair = line.split(';')[0]; const split = pair.indexOf('=');
        cookies.set(pair.slice(0, split), pair.slice(split+1));
      }
      const loc = res.headers.get('location');
      if (!loc) throw Error('authorization stopped: HTTP ' + res.status);
      target = new URL(loc, target).href;
      if (target.startsWith(CALLBACK + '?')) {
        const q = new URL(target).searchParams;
        assert.equal(q.get('state'), state);
        if (q.has('error')) throw Error('authorization: ' + q.get('error') + ': ' + q.get('error_description'));
        assert.ok(q.get('code'));
        return tokenRequest('authorization_code', { code: q.get('code'), redirect_uri: CALLBACK, code_verifier: verifier, resource: RESOURCE });
      }
    }
    throw Error('authorization did not finish');
  }
  return { label, mode, issuer, publicJwk, observations, native: () => tokenRequest('client_credentials', { scope: SCOPE, resource: RESOURCE }), authorizationCode, close: () => new Promise(resolve => server.close(resolve)) };
}

// This is a deliberately small receiver policy model. The tokens below are
// genuinely issued and verified locally, but the policy decisions are fixtures,
// not a native resource server implementation or a complete Actor Profile check.
function receiverPolicy(servers, options = {}) {
  const trusted = new Map();
  for (const as of servers) {
    if (options.omitIssuer === as.label) continue;
    trusted.set(as.issuer, {
      keys: createLocalJWKSet({ keys: [as.publicJwk] }),
      namespace: as.mode === 'direct' ? CLIENT : as.issuer,
      identityTrusted: options.omitIdentity !== as.label,
      delegationTrusted: options.omitDelegation !== as.label,
    });
  }
  return trusted;
}

async function evaluateDelegatedRequest(policy, source, token) {
  // The token issuer/key is selected from configured trust, not act.iss.
  const configured = policy.get(source.issuer);
  if (!configured) return { outcome: 'not accepted', reason: 'issuer not configured' };
  const { payload } = await jwtVerify(token.accessToken, configured.keys, {
    issuer: source.issuer, audience: RESOURCE, algorithms: ['RS256'],
  });
  if (!payload.act) return { outcome: 'not a delegated request', reason: 'no actor claim' };
  if (!configured.identityTrusted || payload.act.iss !== configured.namespace) {
    return { outcome: 'not accepted', reason: 'issuer not trusted for actor namespace' };
  }
  if (!configured.delegationTrusted) {
    return { outcome: 'not accepted', reason: 'issuer not trusted for delegation' };
  }
  if (payload.sub !== SUBJECT || payload.act.sub !== CLIENT) {
    return { outcome: 'not accepted', reason: 'fixture subject or actor not allowed' };
  }
  if (!payload.scope.split(' ').includes(SCOPE)) {
    return { outcome: 'not accepted', reason: 'operation not in token scope' };
  }
  return { outcome: 'accepted', reason: 'issuer, actor namespace and delegation separately accepted' };
}

const result = {
  library: 'oidc-provider@9.16.4', jose: '6.3.1', node: process.version,
  labels: { direct: 'CIMD URL namespace and identifier (Karl proposal)', 'as-scoped': 'AS issuer namespace and CIMD URL (original comparison)' },
  scope: 'local synthetic authorized flows and illustrative receiver policy only', runs: [],
};
for (let run = 1; run <= 3; run++) {
  const as = [];
  const issuance = [];
  const receiver = [];
  const comparisons = [];
  try {
    for (const mode of ['direct', 'as-scoped']) {
      const a = await createAS(mode + '-A', mode, true); as.push(a);
      const b = await createAS(mode + '-B', mode, true); as.push(b);
      const x = await a.authorizationCode();
      const y = await b.authorizationCode();
      for (const [server, token] of [[a,x],[b,y]]) {
        const observed = token.observed;
        assert.equal(observed.status, 200);
        assert.equal(observed.sub, SUBJECT);
        assert.equal(observed.client_id, CLIENT);
        assert.equal(observed.iss, server.issuer);
        assert.deepEqual(observed.act, { iss: mode === 'direct' ? CLIENT : server.issuer, sub: CLIENT });
        issuance.push({ case: mode + '-delegated-' + server.label.at(-1), mode, server: server.label, ...observed });
      }
      assert.notEqual(x.observed.iss, y.observed.iss);
      const pairEqual = x.observed.act.iss === y.observed.act.iss && x.observed.act.sub === y.observed.act.sub;
      assert.equal(pairEqual, mode === 'direct');
      comparisons.push({ mode, tokenIssuersDistinct: true, actorPairsEqual: pairEqual });
      const scenarios = [
        { id: 'both-trusted', options: {}, expectedB: 'accepted' },
        { id: 'B-no-delegation-trust', options: { omitDelegation: b.label }, expectedB: 'not accepted', reasonB: 'issuer not trusted for delegation' },
        { id: 'B-no-identity-trust', options: { omitIdentity: b.label }, expectedB: 'not accepted', reasonB: 'issuer not trusted for actor namespace' },
        { id: 'B-no-token-issuer-trust', options: { omitIssuer: b.label }, expectedB: 'not accepted', reasonB: 'issuer not configured' },
      ];
      for (const scenario of scenarios) {
        const policy = receiverPolicy([a,b], scenario.options);
        const receivedA = await evaluateDelegatedRequest(policy, a, x);
        const receivedB = await evaluateDelegatedRequest(policy, b, y);
        assert.equal(receivedA.outcome, 'accepted');
        assert.equal(receivedB.outcome, scenario.expectedB);
        if (scenario.reasonB) assert.equal(receivedB.reason, scenario.reasonB);
        receiver.push({ mode, case: scenario.id, A: receivedA, B: receivedB });
      }
      const noBasis = await createAS(mode + '-no-basis', mode, false); as.push(noBasis);
      const z = await noBasis.authorizationCode();
      assert.equal(z.observed.iss, noBasis.issuer);
      assert.equal(z.observed.sub, SUBJECT);
      assert.equal(z.observed.client_id, CLIENT);
      assert.equal(z.observed.act, undefined);
      issuance.push({ case: mode + '-no-basis', mode, server: noBasis.label, ...z.observed });
      const noBasisPolicy = receiverPolicy([a,noBasis]);
      const allowed = await evaluateDelegatedRequest(noBasisPolicy, a, x);
      const noActor = await evaluateDelegatedRequest(noBasisPolicy, noBasis, z);
      assert.equal(allowed.outcome, 'accepted');
      assert.equal(noActor.outcome, 'not a delegated request');
      receiver.push({ mode, case: 'both-trusted-only-A-has-basis', A: allowed, B: noActor });
      // Two trusted ASs issue delegated tokens for the same CIMD client but
      // different authorized operations. Both independently validated metadata.
      const other = await createAS(mode + '-other-scope', mode, true, OTHER_SCOPE); as.push(other);
      const t = await other.authorizationCode();
      assert.equal(t.observed.iss, other.issuer);
      assert.equal(t.observed.sub, SUBJECT);
      assert.equal(t.observed.client_id, CLIENT);
      assert.deepEqual(t.observed.act, { iss: mode === 'direct' ? CLIENT : other.issuer, sub: CLIENT });
      assert.equal(t.observed.scope, OTHER_SCOPE);
      issuance.push({ case: mode + '-different-authorized-operation', mode, server: other.label, ...t.observed });
      if (mode === 'direct') assert.deepEqual(t.observed.act, x.observed.act);
      const operationPolicy = receiverPolicy([a,other]);
      const actualA = await evaluateDelegatedRequest(operationPolicy, a, x);
      const actualOther = await evaluateDelegatedRequest(operationPolicy, other, t);
      assert.equal(actualA.outcome, 'accepted');
      assert.deepEqual(actualOther, { outcome: 'not accepted', reason: 'operation not in token scope' });
      receiver.push({ mode, case: 'both-trusted-different-authorized-operation', A: actualA, B: actualOther });
      // Baseline control: native client_credentials is still not a delegated flow.
      const native = await a.native();
      assert.equal(native.observed.status, 200);
      assert.equal(native.observed.client_id, CLIENT);
      assert.equal(native.observed.act, undefined);
      issuance.push({ case: mode + '-client-credentials-control', mode, server: a.label, ...native.observed });
    }
    for (const server of as) {
      assert.ok(server.observations.metadataFetches > 0);
      assert.ok(server.observations.nativeCimdClients > 0);
      assert.equal(server.observations.actorClaimHookCalls, 1);
      assert.equal(server.observations.fixtureLogin, 1);
      assert.equal(server.observations.fixtureConsent, 1);
    }
    result.runs.push({ run, issuance, comparisons, receiver, servers: as.map(({label, mode, issuer, observations}) => ({label, mode, issuer, ...observations})) });
  } finally {
    await Promise.all(as.map(item => item.close()));
  }
}
const json = JSON.stringify(result, null, 2) + '\n';
if (process.env.CIMD_RESULTS_FILE) await writeFile(process.env.CIMD_RESULTS_FILE, json);
process.stdout.write(json);
