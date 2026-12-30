import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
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
const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const keypair = await generateKeyPair('RS256', { extractable: true });
const pub = { ...await exportJWK(keypair.publicKey), kid: 'fixture-client', use: 'sig', alg: 'RS256' };
const doc = {
  client_id: CLIENT, client_name: 'Synthetic client',
  grant_types: ['authorization_code', 'client_credentials'],
  response_types: ['code'], redirect_uris: [CALLBACK],
  token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: 'RS256',
  jwks: { keys: [pub] }, scope: 'openid ' + SCOPE,
};
const resourceConfig = { scope: SCOPE, audience: RESOURCE, accessTokenFormat: 'jwt', accessTokenTTL: 60, jwt: { sign: { alg: 'RS256' } } };

async function createAS(label, allowDelegation) {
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
    scopes: ['openid', SCOPE],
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
    // Experimental profile hook, not stock oidc-provider behavior. The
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
      return { act: { iss: issuer, sub: token.clientId } };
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
    return { status: res.status, signatureVerified: true, iss: payload.iss, sub: payload.sub, client_id: payload.client_id, ...(payload.act ? { act: payload.act } : {}), scope: payload.scope };
  }
  async function authorizationCode() {
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const state = randomUUID();
    const params = new URLSearchParams({ client_id: CLIENT, redirect_uri: CALLBACK, response_type: 'code', scope: 'openid ' + SCOPE, resource: RESOURCE, state, code_challenge: challenge, code_challenge_method: 'S256' });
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
  return { label, issuer, observations, native: () => tokenRequest('client_credentials', { scope: SCOPE, resource: RESOURCE }), authorizationCode, close: () => new Promise(resolve => server.close(resolve)) };
}

const result = { library: 'oidc-provider@9.16.4', jose: '6.3.1', node: process.version, runs: [] };
for (let run = 1; run <= 3; run++) {
  const as = [];
  const cases = [];
  try {
    for (const [name, permitted] of [['AS-A', true], ['AS-B', true], ['AS-no-basis', false]]) as.push(await createAS(name, permitted));
    const [a,b,c] = as;
    const native = await a.native();
    assert.equal(native.status, 200);
    assert.equal(native.client_id, CLIENT);
    assert.equal(native.act, undefined);
    cases.push({ id: 'LAB-NATIVE-01', layer: 'native', result: native });
    const x = await a.authorizationCode();
    assert.deepEqual(x.act, { iss: a.issuer, sub: CLIENT });
    assert.equal(x.sub, SUBJECT);
    cases.push({ id: 'LAB-CIMD-01', layer: 'native + fixture hook', result: x });
    const y = await b.authorizationCode();
    assert.deepEqual(y.act, { iss: b.issuer, sub: CLIENT });
    assert.notEqual(x.act.iss, y.act.iss);
    assert.equal(x.act.sub, y.act.sub);
    assert.equal(y.sub, SUBJECT);
    cases.push({ id: 'LAB-CIMD-02', layer: 'native + fixture hook', result: y, differentIssuerSameClient: true });
    const noBasis = await c.authorizationCode();
    assert.equal(noBasis.sub, SUBJECT);
    assert.equal(noBasis.client_id, CLIENT);
    assert.equal(noBasis.act, undefined);
    cases.push({ id: 'LAB-POLICY-01', layer: 'native + fixture hook', result: noBasis });
    for (const item of as) {
      assert.ok(item.observations.metadataFetches > 0);
      assert.ok(item.observations.nativeCimdClients > 0);
      assert.equal(item.observations.actorClaimHookCalls, 1);
      assert.equal(item.observations.fixtureLogin, 1);
      assert.equal(item.observations.fixtureConsent, 1);
    }
    result.runs.push({ run, cases, servers: as.map(({label, issuer, observations}) => ({ label, issuer, ...observations })) });
  } finally {
    await Promise.all(as.map(item => item.close()));
  }
}
console.log(JSON.stringify(result, null, 2));
