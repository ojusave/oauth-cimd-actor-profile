import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { writeFile } from 'node:fs/promises';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet } from 'jose';
import Provider, { errors } from 'oidc-provider';

// Entirely synthetic, loopback-only feasibility fixture. No external systems,
// credentials or network-backed metadata. Profile rules are application hooks.
const CLIENT = 'https://client.example.invalid/metadata.json';
const PUBLIC = 'https://public-client.example.invalid/metadata.json';
const CALLBACK = 'https://client.example.invalid/callback';
const RESOURCE = 'https://resource.example.invalid/actor-lab';
const SUBJECT = 'synthetic-subject';
const READ = 'lab:read', STATUS = 'lab:status';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
const ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const clientKeys = await generateKeyPair('RS256', { extractable: true });
const clientJwk = { ...await exportJWK(clientKeys.publicKey), kid: 'fixture-client', use:'sig', alg:'RS256' };
const rc = {scope:READ+' '+STATUS, audience:RESOURCE, accessTokenFormat:'jwt', accessTokenTTL:60, jwt:{sign:{alg:'RS256'}}};
const direct = id => ({iss:id, sub:id});

async function createAS(label, {scope=READ, publicClient=false, delegation=true, migration=false, trusted=[]}={}) {
  const id = publicClient ? PUBLIC : CLIENT;
  const server = http.createServer();
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const issuer = 'http://127.0.0.1:'+server.address().port;
  const sign = await generateKeyPair('RS256', {extractable:true});
  const jwk = {...await exportJWK(sign.privateKey),kid:label+'-as',use:'sig',alg:'RS256'};
  const keys = createLocalJWKSet({keys:[{...await exportJWK(sign.publicKey),kid:jwk.kid,use:'sig',alg:'RS256'}]});
  const grants = ['authorization_code', ...(migration?['refresh_token']:[]), ...(trusted.length?[EXCHANGE]:[])];
  const doc = {client_id:id,client_name:'Synthetic CIMD client',grant_types:grants,response_types:['code'],redirect_uris:[CALLBACK],
    token_endpoint_auth_method:publicClient?'none':'private_key_jwt',
    ...(publicClient?{}:{token_endpoint_auth_signing_alg:'RS256',jwks:{keys:[clientJwk]}}),
    scope:'openid '+READ+' '+STATUS+(migration?' offline_access':'')};
  const counts={metadataFetches:0,cimdAccepted:0,consents:0,exchangeEntries:0};
  const storedActor=new Map(), exchangedActor=new WeakMap();
  const audit=[];
  let representation=migration?'as-scoped':'direct';
  const provider=new Provider(issuer,{
    clients:[],jwks:{keys:[jwk]},cookies:{keys:[randomUUID(),randomUUID()]},
    scopes:['openid','offline_access',READ,STATUS],
    findAccount:async (_ctx, accountId)=>({accountId,claims:async()=>({sub:accountId})}),
    interactions:{url:(_ctx, interaction)=>'/fixture-interaction/'+interaction.uid},
    features:{
      registration:{enabled:false},devInteractions:{enabled:false},
      clientIdMetadataDocument:{enabled:true,ack:'draft-03',
        allowFetch:async(_ctx,clientId)=>clientId===id,
        allowClient:async(_ctx,client)=>{const ok=client.clientId===id&&client.clientIdMetadataDocument===true;if(ok)counts.cimdAccepted++;return ok;}},
      resourceIndicators:{enabled:true,getResourceServerInfo:async(_ctx,r)=>{assert.equal(r,RESOURCE);return rc;}},
    },
    fetch:async(url)=>{assert.equal(String(url),id);counts.metadataFetches++;return new Response(JSON.stringify(doc),{status:200,headers:{'content-type':'application/json','cache-control':'max-age=60'}});},
    extraTokenClaims:async(ctx,token)=>{
      if(token.kind!=='AccessToken')return {};
      const g=ctx.oidc.params.grant_type;
      if(g===EXCHANGE){const pair=exchangedActor.get(ctx);assert.ok(pair);return {act:pair};}
      if(g==='authorization_code'){
        assert.equal(token.clientId,id);assert.equal(token.accountId,SUBJECT);
        if(!delegation)return {};
        const pair=representation==='direct'?direct(id):{iss:issuer,sub:id};
        if(migration){assert.ok(token.grantId);storedActor.set(token.grantId,pair);}
        return {act:pair};
      }
      if(g==='refresh_token'){assert.ok(storedActor.has(token.grantId));return {act:storedActor.get(token.grantId)};}
      return {};
    },
  });
  if(trusted.length) provider.registerGrantType(EXCHANGE,async(ctx)=>{
    counts.exchangeEntries++;
    const p=ctx.oidc.params;
    assert.equal(ctx.oidc.client.clientId,CLIENT);
    assert.equal(p.subject_token_type,ACCESS);assert.equal(p.requested_token_type,ACCESS);assert.equal(p.resource,RESOURCE);
    // Fixed trust list with independently configured issuer/key and scope.
    // Each candidate must verify locally; the fixture only accepts its own
    // two authorized synthetic issuers and one known subject/client pair.
    let verified;
    for(const source of trusted){
      try { const {payload}=await jwtVerify(p.subject_token,source.keys,{issuer:source.issuer,audience:RESOURCE,algorithms:['RS256']}); verified={source,payload};break; } catch {}
    }
    assert.ok(verified,'fixture source must be one of the trusted issuers');
    const {source,payload}=verified;
    assert.equal(payload.sub,SUBJECT);assert.equal(payload.client_id,CLIENT);
    assert.deepEqual(payload.act,direct(CLIENT));
    assert.equal(payload.scope,source.scope);
    // Explicit continuation and subject mapping for this one synthetic fixture.
    // Requested scope may not exceed both the signed input and local source policy.
    const permitted=p.scope===payload.scope&&p.scope===source.scope;
    audit.push({source:source.label,sourceIssuer:source.issuer,inputScope:payload.scope,requestedScope:p.scope,permitted});
    if(!permitted)throw new errors.InvalidScope('requested scope is outside the fixture grant');
    exchangedActor.set(ctx,payload.act);
    const out=new provider.AccessToken({client:ctx.oidc.client,accountId:SUBJECT,scope:p.scope,resourceServer:new provider.ResourceServer(RESOURCE,rc),expiresIn:60});
    ctx.oidc.entity('AccessToken',out);
    ctx.body={access_token:await out.save(),issued_token_type:ACCESS,token_type:'Bearer',expires_in:out.expiration,scope:p.scope};
  },['subject_token','subject_token_type','requested_token_type','scope','resource']);
  const callback=provider.callback(),secret=randomUUID();
  server.on('request',async(req,res)=>{
    if(!req.url.startsWith('/fixture-interaction/'))return callback(req,res);
    if(req.headers['x-fixture-secret']!==secret||req.method!=='GET'){res.statusCode=403;return res.end();}
    try{
      const {prompt,params,session,grantId}=await provider.interactionDetails(req,res);
      assert.equal(params.client_id,id);assert.equal(params.redirect_uri,CALLBACK);
      if(prompt.name==='login')return await provider.interactionFinished(req,res,{login:{accountId:SUBJECT}},{mergeWithLastSubmission:false});
      assert.equal(prompt.name,'consent');assert.equal(session.accountId,SUBJECT);counts.consents++;
      const grant=grantId?await provider.Grant.find(grantId):new provider.Grant({accountId:SUBJECT,clientId:id});
      if(prompt.details.missingOIDCScope)grant.addOIDCScope(prompt.details.missingOIDCScope.join(' '));
      for(const [r,s] of Object.entries(prompt.details.missingResourceScopes??{})){assert.equal(r,RESOURCE);grant.addResourceScope(r,s.join(' '));}
      return await provider.interactionFinished(req,res,{consent:{grantId:await grant.save()}},{mergeWithLastSubmission:true});
    }catch(err){console.error('fixture interaction:',err.message);res.statusCode=500;res.end('fixture failed');}
  });
  async function post(grant_type,fields){
    const auth=publicClient?{}:{client_assertion_type:ASSERTION,client_assertion:await new SignJWT({}).setProtectedHeader({alg:'RS256',kid:clientJwk.kid}).setIssuer(id).setSubject(id).setAudience(issuer).setIssuedAt().setExpirationTime('60s').setJti(randomUUID()).sign(clientKeys.privateKey)};
    const params=new URLSearchParams({grant_type,client_id:id,...auth,...fields});
    assert.equal(params.has('client_assertion'),!publicClient);
    const response=await fetch(issuer+'/token',{method:'POST',body:params});
    const body=await response.json();
    if(!response.ok)return {observed:{status:response.status,error:body.error,accessTokenIssued:Boolean(body.access_token)}};
    const {payload}=await jwtVerify(body.access_token,keys,{issuer,audience:RESOURCE,algorithms:['RS256']});
    assert.equal(payload.sub,SUBJECT);assert.equal(payload.client_id,id);
    return {token:body.access_token,refresh:body.refresh_token,observed:{status:response.status,signatureVerified:true,issuer:payload.iss,subject:payload.sub,client:payload.client_id,actor:payload.act??null,scope:payload.scope,refreshIssued:Boolean(body.refresh_token),clientAssertionSent:!publicClient}};
  }
  async function authorize(){
    const verifier=randomBytes(32).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url'),state=randomUUID();
    let target=issuer+'/auth?'+new URLSearchParams({client_id:id,redirect_uri:CALLBACK,response_type:'code',scope:'openid '+scope+(migration?' offline_access':''),resource:RESOURCE,state,code_challenge:challenge,code_challenge_method:'S256',...(migration?{prompt:'consent'}:{})});
    const cookies=new Map();
    for(let step=0;step<12;step++){
      assert.equal(new URL(target).origin,issuer);
      const res=await fetch(target,{redirect:'manual',headers:{cookie:[...cookies].map(([k,v])=>k+'='+v).join('; '),'x-fixture-secret':secret}});
      for(const line of res.headers.getSetCookie()){const pair=line.split(';')[0],sep=pair.indexOf('=');cookies.set(pair.slice(0,sep),pair.slice(sep+1));}
      const loc=res.headers.get('location');assert.ok(loc,'authorization stopped: '+res.status);target=new URL(loc,target).href;
      if(target.startsWith(CALLBACK+'?')){const q=new URL(target).searchParams;assert.equal(q.get('state'),state);assert.ok(q.get('code'),q.get('error_description')??q.get('error'));return post('authorization_code',{code:q.get('code'),redirect_uri:CALLBACK,code_verifier:verifier,resource:RESOURCE});}
    }
    throw Error('authorization did not finish');
  }
  return {label,scope,issuer,keys,counts,audit,authorize,changeRepresentation:()=>{representation='direct';},refresh:token=>post('refresh_token',{refresh_token:token,resource:RESOURCE}),exchange:(token,wanted)=>post(EXCHANGE,{subject_token:token,subject_token_type:ACCESS,requested_token_type:ACCESS,scope:wanted,resource:RESOURCE}),close:()=>new Promise(resolve=>server.close(resolve))};
}

const report={library:'oidc-provider@9.16.4',jose:'6.3.1',node:process.version,limits:'Synthetic loopback ASs; native CIMD resolution, authorization code, PKCE, client authentication, refresh, signing; custom Actor Profile and token exchange policy; not independent validation or a native token exchange implementation.',runs:[]};
for(let repetition=1;repetition<=3;repetition++){
  const instances=[],cases=[];
  const create=async(label,opts)=>{const a=await createAS(label,opts);instances.push(a);return a;};
  const expect=(caseName,result,scope,pair,extra={})=>{assert.equal(result.observed.status,200,JSON.stringify(result.observed));assert.equal(result.observed.signatureVerified,true);assert.equal(result.observed.scope,scope);assert.deepEqual(result.observed.actor,pair);cases.push({case:caseName,...result.observed,...extra});};
  try{
    const a=await create('A',{scope:READ}),b=await create('B',{scope:STATUS});
    const x=await create('exchange',{trusted:[a,b]});
    const ta=await a.authorize(),tb=await b.authorize();
    expect('A input',ta,READ,direct(CLIENT));expect('B input',tb,STATUS,direct(CLIENT));assert.notEqual(a.issuer,b.issuer);
    for(const [source,tok,wanted,allowed] of [[a,ta,READ,true],[b,tb,STATUS,true],[a,ta,STATUS,false],[b,tb,READ,false]]){
      const result=await x.exchange(tok.token,wanted);
      if(allowed){expect(source.label+' exchange '+wanted,result,wanted,direct(CLIENT),{sourceIssuer:source.issuer});assert.equal(result.observed.issuer,x.issuer);}
      else{assert.deepEqual(result.observed,{status:400,error:'invalid_scope',accessTokenIssued:false});cases.push({case:source.label+' exchange '+wanted,...result.observed,sourceIssuer:source.issuer});}
    }
    assert.equal(x.counts.exchangeEntries,4);assert.equal(x.audit.length,4);
    for(const delegation of [true,false]){
      const p=await create('public-'+delegation,{publicClient:true,delegation});
      const out=await p.authorize();expect('public client '+(delegation?'with':'without')+' independent delegation',out,READ,delegation?direct(PUBLIC):null);assert.equal(out.observed.clientAssertionSent,false);
    }
    const m=await create('migration',{migration:true});
    const old=await m.authorize();expect('old grant',old,READ,{iss:m.issuer,sub:CLIENT});assert.ok(old.refresh);
    m.changeRepresentation();
    const refreshed=await m.refresh(old.refresh);expect('old grant refresh after policy change',refreshed,READ,{iss:m.issuer,sub:CLIENT});
    const fresh=await m.authorize();expect('fresh grant after policy change',fresh,READ,direct(CLIENT));assert.ok(fresh.refresh);
    for(const as of instances){assert.ok(as.counts.metadataFetches>0);assert.ok(as.counts.cimdAccepted>0);}
    report.runs.push({repetition,cases,exchangeAudit:x.audit,providers:instances.map(i=>({label:i.label,counts:i.counts}))});
  }finally{await Promise.all(instances.map(a=>a.close()));}
}
const all=report.runs.flatMap(r=>r.cases);
report.summary={repetitions:report.runs.length,observations:all.length,signedJWTsVerified:all.filter(c=>c.signatureVerified).length,expectedScopeDenials:all.filter(c=>c.error==='invalid_scope').length,exchangeRequests:all.filter(c=>c.case.includes(' exchange ')).length,successfulExchanges:all.filter(c=>c.case.includes(' exchange ')&&c.signatureVerified).length,publicClientCases:all.filter(c=>c.case.startsWith('public client')).length,migrationCases:all.filter(c=>c.case.startsWith('old grant')||c.case.startsWith('fresh grant')).length};
if(process.env.CIMD_EXCHANGE_RESULTS)await writeFile(process.env.CIMD_EXCHANGE_RESULTS,JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report,null,2));
