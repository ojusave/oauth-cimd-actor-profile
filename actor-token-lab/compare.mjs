import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet, decodeJwt, calculateJwkThumbprint } from 'jose';
import Provider, { errors } from 'oidc-provider';
// Version-pinned internal verifier, not a public API. Reuse the exact native
// verifier for a *separate* assertion in the isolated extension grant.
import verifyClientAssertion from 'oidc-provider/lib/shared/jwt_client_auth.js';

// All subjects, clients, and cryptographic keys are synthetic. All HTTP traffic
// is loopback, with an in-memory CIMD response. This is not an OAuth server for use.
const CIMD_ID = 'https://client.example.invalid/metadata.json';
const REGISTERED_ID = 'registered-fixture-client';
const CALLBACK = 'https://client.example.invalid/callback';
const RESOURCE = 'https://resource.example.invalid/actor-lab';
const SUBJECT = 'synthetic-subject';
const SCOPE = 'lab:read';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
const ACCESS_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const keyPair = await generateKeyPair('RS256', { extractable: true });
const unrelated = await generateKeyPair('RS256', { extractable: true });
const publicKey = { ...await exportJWK(keyPair.publicKey), kid: 'fixture-key', use: 'sig', alg: 'RS256' };
const expectedThumbprint = await calculateJwkThumbprint(publicKey);
const resourceConfig = { scope: SCOPE, audience: RESOURCE, accessTokenFormat: 'jwt', accessTokenTTL: 60, jwt: { sign: { alg: 'RS256' } } };
function metadata(id) { return { client_id: id, client_name: 'Synthetic client', grant_types: ['authorization_code', EXCHANGE], response_types: ['code'], redirect_uris: [CALLBACK], token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: 'RS256', jwks: { keys: [publicKey] }, scope: 'openid ' + SCOPE }; }

async function createAS(model, policyPermits = true, delegationPermits = true) {
  const id = model === 'cimd' ? CIMD_ID : REGISTERED_ID;
  const server = http.createServer(); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const issuer = 'http://127.0.0.1:' + server.address().port;
  const sign = await generateKeyPair('RS256', { extractable: true });
  const signingJwk = { ...await exportJWK(sign.privateKey), kid: 'fixture-as', use: 'sig', alg: 'RS256' };
  const verificationKeys = createLocalJWKSet({ keys: [{ ...await exportJWK(sign.publicKey), kid: 'fixture-as', use: 'sig', alg: 'RS256' }] });
  const counts = { metadataFetches: 0, acceptedCimd: 0, nativeSubjectIssued: 0, nativeAuthGrantEntry: 0, reusedAuth: 0, distinctVerifierCalls: 0, distinctVerifierPassed: 0, actorPolicyRejected: 0, delegationRejected: 0, delegatedIssued: 0 };
  const actorByContext = new WeakMap();
  const delegationGrants = delegationPermits ? [{ subject: SUBJECT, client: id, scope: SCOPE }] : [];
  const verifiedSubjectTokens = new Set();
  const provider = new Provider(issuer, {
    clients: model === 'cimd' ? [] : [metadata(id)],
    jwks: { keys: [signingJwk] }, cookies: { keys: [randomUUID(), randomUUID()] }, scopes: ['openid', SCOPE],
    findAccount: async (_ctx, accountId) => ({ accountId, claims: async () => ({ sub: accountId }) }),
    interactions: { url: (_ctx, interaction) => '/fixture-interaction/' + interaction.uid },
    features: {
      registration: { enabled: false }, devInteractions: { enabled: false },
      clientIdMetadataDocument: { enabled: true, ack: 'draft-03', allowFetch: async (_ctx, clientId) => model === 'cimd' && clientId === id,
        allowClient: async (_ctx, client) => { const ok = model === 'cimd' && client.clientId === id && client.clientIdMetadataDocument === true; if (ok) counts.acceptedCimd++; return ok; } },
      resourceIndicators: { enabled: true, getResourceServerInfo: async (_ctx, resource) => { assert.equal(resource, RESOURCE); return resourceConfig; } },
    },
    fetch: async (url) => { assert.equal(model, 'cimd'); assert.equal(String(url), id); counts.metadataFetches++; return new Response(JSON.stringify(metadata(id)), { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'max-age=60' } }); },
    extraTokenClaims: async (ctx, token) => {
      if (ctx.oidc.params.grant_type !== EXCHANGE || token.kind !== 'AccessToken') return {};
      const pair = actorByContext.get(ctx); assert.ok(pair, 'grant must establish actor before issuing a delegated token');
      return { act: pair };
    },
  });
  // The provider authenticates the client and checks grant allowance before
  // entering this handler. The handler is a deliberately narrow profile fixture.
  provider.registerGrantType(EXCHANGE, async (ctx) => {
    counts.nativeAuthGrantEntry++;
    const p = ctx.oidc.params, client = ctx.oidc.client;
    assert.equal(client.clientId, id);
    assert.equal(Boolean(client.clientIdMetadataDocument), model === 'cimd');
    assert.equal(await calculateJwkThumbprint(client.jwks.keys[0]), expectedThumbprint);
    if (p.subject_token_type !== ACCESS_TYPE || p.actor_token_type !== JWT_TYPE || p.requested_token_type !== ACCESS_TYPE || p.scope !== SCOPE || p.resource !== RESOURCE) throw new errors.InvalidRequest('fixture accepts only its own subject and configured resource');
    if (!verifiedSubjectTokens.has(p.subject_token)) throw new errors.InvalidRequest('subject is not a locally issued fixture token');
    let subject;
    try { ({ payload: subject } = await jwtVerify(p.subject_token, verificationKeys, { issuer, audience: RESOURCE, algorithms: ['RS256'] })); } catch { throw new errors.InvalidRequest('subject validation failed'); }
    if (subject.sub !== SUBJECT || subject.client_id !== id || subject.scope !== SCOPE || subject.act) throw new errors.InvalidRequest('fixture subject does not meet policy');
    let actor;
    try { actor = decodeJwt(p.actor_token); } catch { throw new errors.InvalidRequest('actor assertion not a JWT'); }
    if (actor.iss !== id || actor.sub !== id || actor.act !== undefined) throw new errors.InvalidRequest('actor credential identity check');
    if (p.actor_token === p.client_assertion && p.client_assertion_type === ASSERTION_TYPE) {
      // §5.3.1 permits reuse of the successful native authentication, so the
      // same JWT is not passed through replay detection a second time.
      counts.reusedAuth++;
    } else {
      // Reuse the library's native JWT client assertion validation with its
      // accepted client keystore. This is scoped to this single lab request.
      const original = p.client_assertion;
      counts.distinctVerifierCalls++;
      try { p.client_assertion = p.actor_token; await verifyClientAssertion(ctx, client.asymmetricKeyStore, alg => !alg.startsWith('HS')); counts.distinctVerifierPassed++; }
      catch { throw new errors.InvalidRequest('separate actor assertion failed validation'); }
      finally { p.client_assertion = original; }
    }
    if (!policyPermits) { counts.actorPolicyRejected++; throw new errors.InvalidRequest('fixture policy does not permit this actor credential'); }
    // Fixed independent subject delegation fixture; never infer it merely
    // from client authentication. No cross-domain or chain semantics claimed.
    if (!delegationGrants.some(g => g.subject === subject.sub && g.client === client.clientId && g.scope === p.scope)) {
      counts.delegationRejected++; throw new errors.CustomOIDCProviderError('actor_unauthorized', 'fixture delegation policy does not authorize the relationship');
    }
    const pair = model === 'cimd' ? { iss: id, sub: id } : { iss: issuer, sub: id };
    actorByContext.set(ctx, pair);
    const out = new provider.AccessToken({ client, accountId: SUBJECT, scope: SCOPE, resourceServer: new provider.ResourceServer(RESOURCE, resourceConfig), expiresIn: 60 });
    ctx.oidc.entity('AccessToken', out);
    const value = await out.save(); counts.delegatedIssued++;
    ctx.body = { access_token: value, issued_token_type: ACCESS_TYPE, token_type: 'Bearer', expires_in: out.expiration, scope: SCOPE };
  }, ['subject_token','subject_token_type','actor_token','actor_token_type','requested_token_type','scope','resource']);
  const callback = provider.callback(); const interactionSecret = randomUUID();
  server.on('request', async (req, res) => {
    if (!req.url.startsWith('/fixture-interaction/')) return callback(req, res);
    if (req.headers['x-fixture-secret'] !== interactionSecret || req.method !== 'GET') { res.statusCode = 403; return res.end(); }
    try {
      const { prompt, params, session, grantId } = await provider.interactionDetails(req, res);
      assert.equal(params.client_id, id); assert.equal(params.redirect_uri, CALLBACK);
      if (prompt.name === 'login') return await provider.interactionFinished(req,res,{login:{accountId:SUBJECT}},{mergeWithLastSubmission:false});
      assert.equal(prompt.name, 'consent'); assert.equal(session.accountId, SUBJECT);
      const grant = grantId ? await provider.Grant.find(grantId) : new provider.Grant({accountId:SUBJECT,clientId:id});
      if (prompt.details.missingOIDCScope) grant.addOIDCScope(prompt.details.missingOIDCScope.join(' '));
      for (const [r, scopes] of Object.entries(prompt.details.missingResourceScopes ?? {})) { assert.equal(r,RESOURCE); grant.addResourceScope(r,scopes.join(' ')); }
      return await provider.interactionFinished(req,res,{consent:{grantId:await grant.save()}},{mergeWithLastSubmission:true});
    } catch (err) { console.error('fixture interaction:', err.message); res.statusCode=500; res.end('fixture failed'); }
  });
  const assertion = async (key=keyPair.privateKey) => new SignJWT({}).setProtectedHeader({alg:'RS256',kid:publicKey.kid}).setIssuer(id).setSubject(id).setAudience(issuer).setIssuedAt().setExpirationTime('60s').setJti(randomUUID()).sign(key);
  async function post(grant_type, client_assertion, fields) {
    const res = await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({grant_type,client_id:id,client_assertion_type:ASSERTION_TYPE,client_assertion,...fields})});
    return { status: res.status, body: await res.json() };
  }
  async function nativeSubject() {
    const verifier=randomBytes(32).toString('base64url'), challenge=createHash('sha256').update(verifier).digest('base64url'), state=randomUUID();
    let target=issuer+'/auth?'+new URLSearchParams({client_id:id,redirect_uri:CALLBACK,response_type:'code',scope:'openid '+SCOPE,resource:RESOURCE,state,code_challenge:challenge,code_challenge_method:'S256'});
    const cookies=new Map();
    for(let step=0;step<12;step++) {
      assert.equal(new URL(target).origin, issuer);
      const res=await fetch(target,{redirect:'manual',headers:{cookie:[...cookies].map(([k,v])=>k+'='+v).join('; '),'x-fixture-secret':interactionSecret}});
      for(const line of res.headers.getSetCookie()) {const pair=line.split(';')[0],sep=pair.indexOf('=');cookies.set(pair.slice(0,sep),pair.slice(sep+1));}
      const loc=res.headers.get('location'); if(!loc) throw new Error('authorization stopped: '+res.status); target=new URL(loc,target).href;
      if(target.startsWith(CALLBACK+'?')) {
        const q=new URL(target).searchParams; assert.equal(q.get('state'),state); assert.ok(q.get('code'), q.get('error_description')??q.get('error'));
        const resp=await post('authorization_code',await assertion(),{code:q.get('code'),redirect_uri:CALLBACK,code_verifier:verifier,resource:RESOURCE});
        assert.equal(resp.status,200,JSON.stringify(resp.body)); const token=resp.body.access_token;
        const {payload}=await jwtVerify(token,verificationKeys,{issuer,audience:RESOURCE,algorithms:['RS256']}); assert.equal(payload.sub,SUBJECT); assert.equal(payload.client_id,id); assert.equal(payload.act,undefined);
        assert.equal(payload.scope,SCOPE); verifiedSubjectTokens.add(token); counts.nativeSubjectIssued++; return token;
      }
    }
    throw new Error('authorization did not finish');
  }
  async function exchange(subjectToken, mode) {
    const before={...counts};
    const auth=await assertion(mode==='authentication-control' ? unrelated.privateKey : keyPair.privateKey);
    const actor=mode==='separate' ? await assertion() : mode==='actor-key-control' ? await assertion(unrelated.privateKey) : auth;
    const response=await post(EXCHANGE,auth,{subject_token:subjectToken,subject_token_type:ACCESS_TYPE,actor_token:actor,actor_token_type:JWT_TYPE,requested_token_type:ACCESS_TYPE,scope:SCOPE,resource:RESOURCE});
    const delta=Object.fromEntries(Object.entries(counts).map(([k,v])=>[k,v-before[k]]));
    const observation={mode,status:response.status,assertionRelationship:auth===actor?'same':'separate',delta};
    if(response.status===200) {const {payload}=await jwtVerify(response.body.access_token,verificationKeys,{issuer,audience:RESOURCE,algorithms:['RS256']}); Object.assign(observation,{verified:true,tokenIssuer:payload.iss,subject:payload.sub,client:payload.client_id,actor:payload.act,scope:payload.scope});}
    else Object.assign(observation,{error:response.body.error,errorDescription:response.body.error_description,accessTokenIssued:Boolean(response.body.access_token)});
    return observation;
  }
  return {id,issuer,counts,nativeSubject,exchange,close:()=>new Promise(resolve=>server.close(resolve))};
}

const report={library:'oidc-provider@9.16.4',jose:'6.3.1',node:process.version,scope:'local custom extension over native OAuth library; no stock token-exchange or Actor Profile implementation',runs:[]};
for(let repetition=1;repetition<=3;repetition++) {
  const cases=[], instances=[];
  try {
    for(const [model,policy,delegation] of [['registered',true,true],['cimd',true,true],['cimd',false,true],['cimd',true,false]]) {
      const lab=await createAS(model,policy,delegation); instances.push(lab); const subject=await lab.nativeSubject();
      const modes=policy&&delegation?['same','separate',...(model==='cimd'?['actor-key-control','authentication-control']:[])]:['same'];
      for(const mode of modes) {
        const observation=await lab.exchange(subject,mode); const c={model,policy,delegation,...observation};
        if(mode==='authentication-control') {assert.equal(c.status,401); assert.equal(c.error,'invalid_client'); assert.equal(c.delta.nativeAuthGrantEntry,0); assert.equal(c.accessTokenIssued,false);}
        else if(mode==='actor-key-control') {assert.equal(c.status,400);assert.equal(c.error,'invalid_request');assert.equal(c.delta.nativeAuthGrantEntry,1);assert.equal(c.delta.distinctVerifierCalls,1);assert.equal(c.delta.distinctVerifierPassed,0);assert.equal(c.accessTokenIssued,false);}
        else if(!policy) {assert.equal(c.status,400);assert.equal(c.error,'invalid_request');assert.equal(c.delta.actorPolicyRejected,1);assert.equal(c.delta.reusedAuth,1);assert.equal(c.accessTokenIssued,false);}
        else if(!delegation){assert.equal(c.status,400);assert.equal(c.error,'actor_unauthorized');assert.equal(c.delta.delegationRejected,1);assert.equal(c.delta.reusedAuth,1);assert.equal(c.accessTokenIssued,false);}
        else {assert.equal(c.status,200,JSON.stringify(c));assert.equal(c.verified,true);assert.equal(c.tokenIssuer,lab.issuer);assert.equal(c.subject,SUBJECT);assert.equal(c.client,lab.id);assert.deepEqual(c.actor,{iss:model==='cimd'?lab.id:lab.issuer,sub:lab.id});assert.equal(c.scope,SCOPE);assert.equal(c.delta.delegatedIssued,1);assert.equal(c.delta.reusedAuth,mode==='same'?1:0);assert.equal(c.delta.distinctVerifierCalls,mode==='separate'?1:0);assert.equal(c.delta.distinctVerifierPassed,mode==='separate'?1:0);}
        cases.push(c);
      }
      assert.equal(lab.counts.nativeSubjectIssued,1);
      if(model==='cimd') {assert.ok(lab.counts.metadataFetches>0);assert.ok(lab.counts.acceptedCimd>0);} else {assert.equal(lab.counts.metadataFetches,0);assert.equal(lab.counts.acceptedCimd,0);}
      cases[cases.length-1].fixtureTotals={...lab.counts};
    }
    report.runs.push({repetition,cases});
  } finally {await Promise.all(instances.map(lab=>lab.close()));}
}
const all=report.runs.flatMap(r=>r.cases);
report.summary={repetitions:report.runs.length,exchangeObservations:all.length,verifiedDelegatedTokens:all.filter(c=>c.verified).length,expectedRejections:all.filter(c=>c.error).length,nativeSubjectTokens:all.reduce((n,c)=>n+(c.fixtureTotals?.nativeSubjectIssued??0),0),metadataBackedSuccessfulExchanges:all.filter(c=>c.model==='cimd'&&c.verified).length};
if(process.env.CIMD_ACTOR_TOKEN_RESULTS) await writeFile(process.env.CIMD_ACTOR_TOKEN_RESULTS,JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report,null,2));
