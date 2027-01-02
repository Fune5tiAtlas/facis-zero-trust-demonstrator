'use strict';
// No network. These tests exercise mode selection and recovery with a stub
// transport and a virtual cache wait. They cannot establish live readiness.
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const https = require('node:https');
const {fixture,response,sources} = require('./auth-fixture.cjs');
const createRuntime = require('../../flows/demonstrator/scenario-runtime.cjs');
const {STEP_NAMES} = require('../../flows/demonstrator/scenario-step-client.mjs');
const profile = {profile:'participant-reader'};
const live = {FACIS_SCENARIO_MODE:'live'};

function harness(binding,options=live,audit={write(){}}) {
  const {a,session,req} = fixture();
  const context = {};
  const init = new Function('nodeUrl','crypto','https','node','context','global','Buffer','env',sources.standalone);
  init(require('node:url'),crypto,{}, {status(){}},context,
    {get:key=>key==='facisScenarioRuntime' ? binding : key==='facisScenarioAudit' ? audit : undefined,set(){}},Buffer,{get:key=>options[key]});
  a.hooks = context._facisAuth.hooks;
  a.refreshHooks = context._facisAuth.refreshHooks;
  for (const id of ['one','two','observer']) session(id,{sub:'test-'+id,sid:'session-'+id,
    preferred_username:'operator-'+id,realm_access:{roles:[id==='observer' ? 'ztd-observer' : 'ztd-operator']}});
  session('missing-name',{sub:'test-no-operator',preferred_username:undefined});
  return {a,async status() {
    const res=response();
    await a.status(req('status',{},'one'),res);
    return res.body;
  },async hook(name,data={},id='one') {
    const res=response(),r=req('unused',{},id);
    r.body=data;
    await a.scenarioHook('/ztd/scenario/'+name,r,res);
    return res;
  }, async command(type,data={},id='one') {
    const res=response();
    await a.command(req(type,data,id),res,msg=>{res.forwarded=msg;});
    return res;
  }};
}

function local(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'scenario-runtime-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'state.json');
  // Deliberately test-only wire shapes. Actual provider codecs are required
  // in server settings and are never derived from these examples.
  const contracts=Object.fromEntries(STEP_NAMES.map(name=>[name,{
    path:name,method:'POST',encode:value=>({value}),decode:data=>data.result
  }]));
  const config={baseURL:'https://test.invalid/',recoveryFile,contracts,getBearerToken:async()=>'test-only'};
  const calls=[];
  let bit=0, fault=null;
  t.mock.method(https,'request',(url,opts,cb)=>{
    const step=new URL(url).pathname.slice(1);
    const req=new EventEmitter();
    req.destroy=()=>{};
    req.end=data=>queueMicrotask(()=>{
      assert.equal(opts.rejectUnauthorized,true);
      assert.equal(opts.headers.authorization,'Bearer test-only');
      assert.ok(fs.existsSync(recoveryFile),'mark recovery before any outbound call');
      calls.push(step);
      if (step==='publish-status') bit=JSON.parse(data).value;
      const responses={'publish-status':true,'read-status':bit,'retire-fixture-token':true,
        'verify-revocation':bit?'revoked':'verified','reset-resource':{status:'reset',seedVersion:'v1'},
        'reset-participant':{state:'idle',history:[{state:'idle',reason:'reset'}]},'observe-bootstrap':'ready'};
      const res=new EventEmitter();
      res.destroy=()=>{};
      res.statusCode=fault===step?503:200;
      res.headers={'content-type':'application/json'};
      cb(res);
      res.emit('data',Buffer.from(JSON.stringify({result:responses[step],private:'test-only'})));
      res.emit('end');
    });
    return req;
  });
  function runtime() {
    const bound=createRuntime(config);
    return {mode:'live',bind() {
      const real=bound.bind();
      return {...real,step(name,value) {
        if (!['cache-expiry','fixture-cache-expiry'].includes(name)) return real.step(name,value);
        assert.equal(value.statusListSeconds,60);
        calls.push('wait-60');
        return true;
      }};
    }};
  }
  return {config,runtime,recoveryFile,calls,fail:step=>{fault=step;}};
}

test('only explicit modes enable hooks and a broken live binding always fails closed',async()=>{
  assert.equal((await harness(null,{}).status()).scenarioMode,'disabled');
  for (const options of [{FACIS_SCENARIO_FIXTURES:'1'},{FACIS_SCENARIO_MODE:'fixture'}]) {
    const h=harness(null,options);
    assert.equal((await h.status()).scenarioFixtures,true);
    assert.equal((await h.hook('reset')).body.data.scenario.fixtureOnly,true);
  }
  for (const [options,binding] of [[live,null],[live,{mode:'live',bind:()=>({})}],
    [{...live,FACIS_SCENARIO_FIXTURES:'1'},null],[{FACIS_SCENARIO_MODE:'typo'},null]]) {
    const h=harness(binding,options);
    const status=await h.status();
    assert.equal(status.scenarioMode,'unavailable');
    assert.equal(status.scenarioFixtures,false);
    assert.equal(status.scenarioLive,false);
    assert.equal((await h.hook('reset')).statusCode,503);
    assert.equal((await h.command('participant-demo')).statusCode,400);
    const denied=await h.command('start',{scenario:'test-only',commandId:'s'});
    const trace=await h.command('scenario-evidence',{attemptId:denied.body.error.attemptId});
    assert.deepEqual(trace.body.data.evidence.records[0].input,{});
    assert.equal(h.a.hooks.beginPublication(),null);
  }
});

test('server binding requires HTTPS, all codecs and a private persistent marker',t=>{
  const {config}=local(t);
  assert.throws(()=>createRuntime({...config,baseURL:'http://test.invalid/'}),{code:'SCENARIO_CONFIG_INVALID'});
  assert.throws(()=>createRuntime({...config,contracts:{}}),{code:'SCENARIO_CONTRACT_INCOMPLETE'});
  assert.throws(()=>createRuntime({...config,recoveryFile:'relative'}),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  const runtime=createRuntime(config);
  const a=runtime.bind();
  const release=a.acquire();
  assert.equal(a.acquire(),null);
  assert.throws(()=>runtime.bind(),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  release();
  const b=runtime.bind();
  assert.equal(a.acquire(),null);
  assert.throws(()=>a.checkpoint(null),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  assert.throws(()=>b.step('read-status'),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
});

test('a live binding without an audit writer does not dispatch requests',async t=>{
  const io=local(t),h=harness(io.runtime(),live,null);
  assert.equal((await h.status()).scenarioMode,'unavailable');
  assert.equal((await h.hook('reset')).statusCode,503);
  assert.deepEqual(io.calls,[]);
});

test('a replacement flow waits for the current lease and then binds on the next authenticated request',async t=>{
  const io=local(t),runtime=io.runtime();
  const prior=runtime.bind();
  const release=prior.acquire();
  const h=harness(runtime);
  assert.equal((await h.status()).scenarioMode,'unavailable');
  assert.equal((await h.hook('reset')).statusCode,503);
  assert.deepEqual(io.calls,[]);
  release();
  const ready=await h.status();
  assert.equal(ready.scenarioMode,'live');
  assert.equal(ready.scenarioResetRequired,true);
  assert.equal(prior.acquire(),null);
  assert.equal((await h.hook('reset')).statusCode,200);
});

test('live binding never dispatches fixture profiles, raw credentials, unsupported hooks or simulated journeys',async t=>{
  const io=local(t),h=harness(io.runtime());
  const status=await h.status();
  assert.equal(status.scenarioMode,'live');
  assert.equal(status.scenarioFixtures,false);
  assert.equal(status.scenarioLive,true);
  assert.equal(status.scenarioResetRequired,true);
  assert.equal((await h.command('participant-demo')).statusCode,400);
  assert.equal((await h.hook('reset',{},'observer')).statusCode,403);
  assert.equal((await h.hook('reset',{},'missing-name')).statusCode,403);
  assert.equal((await h.command('participant-demo',{},'missing-name')).statusCode,400);
  assert.equal((await h.hook('tamper')).statusCode,503);
  const invalid=await h.hook('revoke',{...profile,credential:'test-only'});
  assert.equal(invalid.statusCode,400);
  assert.doesNotMatch(JSON.stringify(invalid.body),/test-only/);
  assert.equal((await h.hook('revoke',{profile:'unknown'})).statusCode,400);
  assert.deepEqual(io.calls,[]);
  assert.equal((await h.hook('reset')).statusCode,200);
  assert.equal(fs.existsSync(io.recoveryFile),false);
  for (const type of ['reset','start','next']) {
    assert.equal((await h.command(type,{commandId:'s',scenario:'atlas-successful-call'})).statusCode,409);
  }
  for (const data of [{scenario:'atlas-revoked-credential'},{profile:'participant-writer'},{variant:'rule-deny'}]) {
    assert.equal((await h.command('participant-demo',data)).statusCode,400);
  }
  const revoke=await h.hook('revoke',profile);
  assert.equal(revoke.statusCode,200);
  const row=revoke.body.data.scenario;
  assert.equal(row.mode,'live');
  assert.equal(row.fixtureOnly,false);
  assert.deepEqual(row.readBack.map(x=>x.result),[0,1]);
  const wait=row.steps.find(x=>x.step==='cache-expiry');
  assert.equal(wait.simulated,false);
  assert.equal(wait.waitSeconds,60);
  assert.equal(row.steps.at(-1).result,'revoked');
  assert.equal((await h.status()).scenarioState,'revoked');
  assert.equal((await h.command('participant-demo')).statusCode,400);
  assert.equal((await h.hook('reset',{},'two')).statusCode,409);
  const raw=fs.readFileSync(io.recoveryFile,'utf8');
  assert.equal(JSON.parse(raw).status,0);
  assert.doesNotMatch(raw+JSON.stringify(row),/session-one|test-only/);
  assert.deepEqual(io.calls,['publish-status','read-status','wait-60','reset-resource','reset-participant',
    'observe-bootstrap','read-status','publish-status','read-status','wait-60','retire-fixture-token','verify-revocation']);
});

test('failure stops at the failed step, retains recovery through a restart, clears only after verified reset',async t=>{
  const io=local(t),h=harness(io.runtime());
  await h.hook('reset');
  io.fail('retire-fixture-token');
  const failed=await h.hook('revoke',profile);
  assert.equal(failed.statusCode,503);
  assert.equal(failed.body.error.step,'retire-fixture-token');
  assert.equal(io.calls.at(-1),'retire-fixture-token');
  assert.equal(failed.body.data.scenario.failureCode,'SCENARIO_HTTP_FAILURE');
  assert.equal((await h.status()).scenarioRecoveryRequired,true);
  assert.equal(h.a.hooks.beginPublication(),null);
  const restarted=harness(io.runtime());
  assert.equal((await restarted.status()).scenarioRecoveryRequired,true);
  assert.equal((await restarted.command('participant-demo')).statusCode,400);
  io.fail('observe-bootstrap');
  const restore=await restarted.hook('reset',{},'two');
  assert.equal(restore.statusCode,503);
  assert.equal(restore.body.data.scenario.previousAttemptId,failed.body.data.scenario.attemptId);
  assert.equal(restore.body.data.scenario.baseline.status,0);
  assert.equal(fs.existsSync(io.recoveryFile),true);
  io.fail(null);
  const confirmed=await restarted.hook('reset',{},'two');
  assert.equal(confirmed.statusCode,200);
  assert.equal(confirmed.body.data.scenario.recovery,true);
  assert.equal(fs.existsSync(io.recoveryFile),false);
  assert.equal((await restarted.status()).scenarioState,'idle');
});

test('runner and publication remain serialized while all legacy commands are retired',async t=>{
  const io=local(t),h=harness(io.runtime());
  await h.hook('reset');
  const release=h.a.hooks.beginPublication();
  assert.equal((await h.status()).scenarioState,'publication');
  assert.equal(h.a.hooks.beginPublication(),null);
  assert.equal((await h.hook('revoke',profile)).statusCode,409);
  assert.equal((await h.hook('reset')).statusCode,409);
  release();
  const baseline=io.calls.slice();
  for (const type of ['participant-demo','participant-state','participant-reset']) {
    const res=await h.command(type,{confirmShared:'yes'});
    assert.equal(res.statusCode,400);
    assert.equal(res.forwarded,undefined);
  }
  assert.deepEqual(io.calls,baseline);
  assert.equal((await h.status()).scenarioState,'idle');
  assert.equal((await h.hook('revoke',profile)).statusCode,200);
  assert.equal(h.a.hooks.beginPublication(),null);
  const reset=await h.hook('reset');
  assert.equal(reset.statusCode,200);
  const attemptId=reset.body.data.scenario.attemptId;
  const audit=await h.command('scenario-evidence',{attemptId},'observer');
  assert.equal(audit.statusCode,200);
  assert.equal((await h.status()).scenarioState,'idle');
});

test('corrupt or unwritable recovery storage prevents outbound calls',async t=>{
  const io=local(t);
  fs.writeFileSync(io.recoveryFile,'broken');
  const unavailable=harness(io.runtime());
  assert.equal((await unavailable.status()).scenarioMode,'unavailable');
  fs.unlinkSync(io.recoveryFile);
  const h=harness(io.runtime());
  fs.mkdirSync(io.recoveryFile);
  const result=await h.hook('reset');
  assert.equal(result.statusCode,503);
  assert.equal(result.body.error.step,'recovery-checkpoint');
  assert.equal((await h.status()).scenarioRecoveryRequired,true);
  assert.deepEqual(io.calls,[]);
});

test('durable hook audit preserves the observed acquisition result and safe failure details',async t=>{
  const {createAudit}=require('../../flows/demonstrator/scenario-audit.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'scenario-durable-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(fs.realpathSync(dir),'private.jsonl');
  fs.writeFileSync(file,'',{mode:0o600});
  const refused={outcome:'refused',code:'CRED-OUTCOME-NOT-VERIFIED',cause:'CRED-REVOKED'};
  for (const observed of [refused,{outcome:'activated'},{...refused,cause:'UNEXPECTED'},null]) {
    let bit=0;
    const binding={mode:'live',bind:()=>({
      requireAcquisition:true,acquire:()=>()=>{},checkpoint(){},
      async step(name,value) {
        if (name==='publish-status') bit=value;
        if (name==='acquire-route' && !observed)
          throw Object.assign(Error('omit-this'),{code:'SCENARIO_HTTP_FAILURE',runnerCode:'HOOK-STEP-FAILED'});
        return {'publish-status':true,'read-status':bit,'fixture-cache-expiry':true,
          'reset-resource':{status:'reset',seedVersion:'v1'},
          'reset-participant':{state:'idle',history:[{state:'idle',reason:'reset'}]},
          'observe-bootstrap':'ready','retire-fixture-token':true,'verify-revocation':'revoked',
          'acquire-route':{...observed,private:'omit-this'}}[name];
      }
    })};
    const h=harness(binding,live,createAudit({file}));
    assert.equal((await h.hook('reset')).statusCode,200);
    const res=await h.hook('revoke',profile);
    const success=observed===refused;
    assert.equal(res.statusCode,success?200:503);
    const data=fs.readFileSync(file,'utf8');
    assert.doesNotMatch(data,/omit-this|operator-one/);
    const last=JSON.parse(data.trim().split('\n').at(-1));
    assert.equal(last.attemptId,res.body.data.scenario.attemptId);
    assert.equal(last.state,success?'completed':'failed');
    assert.equal(last.step,success?undefined:'acquire-route');
    assert.deepEqual(last.acquireRoute,observed??undefined);
    assert.equal(last.failureCode,success?undefined:observed?'SCENARIO_READBACK_MISMATCH':'SCENARIO_HTTP_FAILURE');
    assert.equal(last.runnerCode,observed?undefined:'HOOK-STEP-FAILED');
    const invalid={...last,step:'arbitrary',failureCode:'unbounded message',runnerCode:'unbounded message',
      acquireRoute:{outcome:'refused',code:'unbounded message',cause:'other'},extra:'omit-this'};
    createAudit({file}).write(invalid);
    const safe=JSON.parse(fs.readFileSync(file,'utf8').trim().split('\n').at(-1));
    for (const k of ['step','failureCode','runnerCode','acquireRoute','extra']) assert.equal(Object.hasOwn(safe,k),false);
  }
});

// The live journey over the real hook route, lock, checkpoint, runner client and audit. The runner and the
// feed are stand-ins; the clock is real, the waits are not.
const EXPECTED={gatewayPeer:'spiffe://b/gateway',guardCaller:'spiffe://b/store'};
function liveRun(t,{values={},errors={},feed,expected=EXPECTED}={}) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'scenario-run-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(fs.realpathSync(dir),'state.json'), tokenFile=path.join(dir,'token');
  const auditFile=path.join(fs.realpathSync(dir),'audit.jsonl');
  fs.writeFileSync(recoveryFile+'.generation','0'); fs.writeFileSync(tokenFile,'runner-bearer');
  fs.writeFileSync(auditFile,'',{mode:0o600});
  const calls=[];
  let bit=0;
  t.mock.method(https,'request',(url,opts,cb)=>{
    const req=new EventEmitter();
    req.destroy=()=>{};
    req.end=data=>queueMicrotask(()=>{
      const step=new URL(url).pathname.split('/').pop(), body=JSON.parse(data);
      calls.push({step,body});
      if (step==='publish-status') bit=body.value;
      const value={'publish-status':bit,'read-status':bit,'retire-fixture-token':true,
        'verify-revocation':bit?'revoked':'verified','reset-resource':{status:'reset',seedVersion:'v1'},
        'reset-participant':{state:'idle',history:[{state:'idle',reason:'reset'}]},'observe-bootstrap':'ready',
        'acquire-route':bit?{outcome:'refused',code:'CRED-OUTCOME-NOT-VERIFIED',cause:'CRED-REVOKED'}:{outcome:'activated'},
        'rotate-credential':{rotated:true,issuedAt:'2027-01-01T10:00:00Z'},
        'read-report':{outcome:'success',reportId:'private-report-id'},...values}[step];
      const error=errors[step];
      const res=new EventEmitter();
      res.destroy=()=>{};
      res.statusCode=error?502:200;
      res.headers={'content-type':'application/json'};
      cb(res);
      res.emit('data',Buffer.from(JSON.stringify({requestId:body.requestId,step,...(error?{error}:{value})})));
      res.emit('end');
    });
    return req;
  });
  const bound=createRuntime.forRunner({baseURL:'https://runner.invalid',tokenFile,recoveryFile,...expected});
  const binding={mode:'live',bind() {
    const real=bound.bind();
    return {...real,step:(name,...rest)=>name==='fixture-cache-expiry' ? true : real.step(name,...rest),
      journey:real.journey && (options=>real.journey({...options,wait:async()=>{}}))};
  }};
  const {createAudit}=require('../../flows/demonstrator/scenario-audit.cjs');
  const h=harness(binding,live,createAudit({file:auditFile}));
  globalThis.flow={get:key=>key==='facisSecurityFeed' ? feed : undefined};
  t.after(()=>{ delete globalThis.flow; });
  return {h,calls,recoveryFile,names:()=>calls.map(c=>c.step),audit:()=>fs.readFileSync(auditFile,'utf8')};
}
const channel=(state,extra={})=>({source:'gateway-a',kind:'channel_state',ts:new Date().toISOString(),
  run_id:'gateway-a-1',seq:7,correlation_id:'gateway-a-1',payload:{state,detail:'binding_sha256=ab peer=spiffe://b/gateway',...extra}});
const decision=(state,extra={})=>({source:'guard-b',kind:'decision',ts:new Date().toISOString(),
  run_id:'guard-b-1',seq:9,correlation_id:'guard-decision',payload:{state,caller_spiffe_id:'spiffe://b/store',resource:'POST https://guard.zone-b.invalid/demo',...extra}});
// Serves events as they are at the time of asking, with the real feed's time rule.
const feedOf=(...events)=>({watch:()=>true,missed:()=>false,since:(source,kind,from)=>events.map(e=>typeof e==='function'?e():e)
  .filter(e=>e.source===source && e.kind===kind && Date.parse(e.ts)>=from)});
const states=run=>run.steps.map(s=>s.state);
const RUN_CALLS=['reset-participant','observe-bootstrap','rotate-credential','verify-revocation',
  'retire-fixture-token','acquire-route','read-report'];

test('a live journey runs the seven steps in order under one run ID and shows no secret',async t=>{
  const f=liveRun(t,{feed:feedOf(()=>channel('attested'),()=>decision('allowed'))});
  assert.equal((await f.h.hook('run')).body.error.code,'SCENARIO_RESET_REQUIRED');
  assert.equal((await f.h.hook('reset')).statusCode,200);
  f.calls.length=0;
  const res=await f.h.hook('run');
  assert.equal(res.statusCode,200,JSON.stringify(res.body));
  assert.deepEqual(f.names(),RUN_CALLS);
  const {run,runId}=res.body.data.scenario;
  assert.equal(run.result,'passed');
  assert.deepEqual(run.steps.map(s=>s.id),['registration','issued','presented','token','channel','decision','response']);
  assert.deepEqual(states(run),Array(7).fill('passed'));
  for (const {step,body} of f.calls) assert.equal(body.requestId,runId+'-'+step);
  assert.deepEqual(run.steps.filter(s=>s.matchedByTime).map(s=>[s.id,s.requestId]),[['channel','gateway-a-1/7'],['decision','guard-b-1/9']]);
  assert.match(run.steps[5].detail,/^spiffe:\/\/b\/store POST https:\/\/guard\.zone-b\.invalid\/demo$/);
  // The run leaves the scenario as it found it, for every viewer.
  assert.equal(fs.existsSync(f.recoveryFile),false);
  const status=await f.h.status();
  assert.equal(status.scenarioState,'idle');
  assert.equal(status.scenarioRun.runId,runId);
  const row=JSON.parse(f.audit().trim().split('\n').at(-1));
  assert.deepEqual([row.action,row.state,row.runId,row.runResult],['run','completed',runId,'passed']);
  for (const text of [JSON.stringify(res.body),JSON.stringify(status),f.audit()])
    assert.doesNotMatch(text,/private-report-id|runner-bearer/);
  // A revoke or a reset ends what the page shows of the run; its audit record stays.
  assert.equal((await f.h.hook('revoke',profile)).statusCode,200);
  assert.equal((await f.h.status()).scenarioRun,null);
  assert.match(f.audit(),new RegExp(runId));
});

test('a journey set to read guard-a takes its decision and not guard-b\'s',async t=>{
  for (const [source,state] of [['guard-a','passed'],['guard-b','unknown']]) {
    const f=liveRun(t,{expected:{...EXPECTED,guardSource:'guard-a'},feed:feedOf(()=>channel('attested'),()=>decision('allowed',{}))});
    globalThis.flow={get:key=>key==='facisSecurityFeed' ? feedOf(()=>channel('attested'),()=>({...decision('allowed'),source})) : undefined};
    await f.h.hook('reset');
    const {run}=(await f.h.hook('run')).body.data.scenario;
    assert.deepEqual([run.steps[5].source,run.steps[5].state],['guard-a',state]);
    t.mock.restoreAll();
  }
});

test('an allowed call for another resource does not confirm the report, and a denial of the caller always counts',async t=>{
  const other={resource:'GET https://guard.zone-b.invalid/state'};
  for (const [state,row] of [['allowed','unknown'],['denied','failed']]) {
    const f=liveRun(t,{feed:feedOf(()=>channel('attested'),()=>decision(state,other))});
    await f.h.hook('reset');
    const {run}=(await f.h.hook('run')).body.data.scenario;
    assert.equal(run.steps[5].state,row);
    t.mock.restoreAll();
  }
});

test('an observer sees a live journey and cannot start one; a browser cannot name its input',async t=>{
  const f=liveRun(t,{feed:feedOf()});
  await f.h.hook('reset');
  f.calls.length=0;
  assert.equal((await f.h.hook('run',{},'observer')).statusCode,403);
  assert.equal((await f.h.hook('run',{runId:'x'})).statusCode,400);
  assert.deepEqual(f.calls,[]);
});

test('after a revoke the journey stops where the credential is presented and nothing follows',async t=>{
  const f=liveRun(t,{feed:feedOf(()=>channel('attested'),()=>decision('allowed'))});
  await f.h.hook('reset');
  assert.equal((await f.h.hook('revoke',profile)).statusCode,200);
  f.calls.length=0;
  const res=await f.h.hook('run');
  assert.equal(res.statusCode,200);
  const {run}=res.body.data.scenario;
  assert.equal(run.result,'refused');
  assert.deepEqual(states(run),['passed','passed','failed','not_run','not_run','not_run','not_run']);
  assert.equal(run.steps[2].reason,'CRED-REVOKED');
  assert.deepEqual(f.names(),RUN_CALLS.slice(0,4));
  // Still revoked: only a reset ends it, and a restart asks for one.
  assert.equal((await f.h.status()).scenarioState,'revoked');
  assert.ok(fs.existsSync(f.recoveryFile));
  assert.equal((await f.h.hook('reset')).statusCode,200);
  assert.equal((await f.h.status()).scenarioRun,null);
});

test('a journey whose channel or decision never reached the feed is UNKNOWN and not passed',async t=>{
  const old={ts:new Date(Date.now()-60000).toISOString()};
  let f;
  for (const [feed,channelState,decisionState] of [[undefined,'unknown','unknown'],
    [feedOf(()=>channel('attested')),'passed','unknown'],
    [feedOf({...channel('attested'),...old},{...decision('allowed'),...old}),'unknown','unknown'],
    // Another peer's channel and another caller's decision are not this run's.
    [feedOf(()=>channel('attested',{detail:'binding_sha256=ab peer=spiffe://b/gateway-other'}),
      ()=>decision('allowed',{caller_spiffe_id:'spiffe://b/other'})),'unknown','unknown'],
    [{},'unknown','unknown'],
    // A refusal counts over an acceptance; another caller's denial does not.
    [feedOf(()=>channel('attested'),()=>decision('denied',{caller_spiffe_id:'not_evaluated'}),()=>decision('allowed')),'passed','failed'],
    [feedOf(()=>channel('attested'),()=>decision('denied',{caller_spiffe_id:'spiffe://b/other'})),'passed','unknown'],
    [feedOf(()=>channel('attested'),()=>f.calls.some(c=>c.step==='read-report') ?
      channel('refused',{reason_code:'CHAN-MEASUREMENT-MISMATCH'}) : decision('allowed'),()=>decision('allowed')),'failed','passed'],
    // A handshake that failed without a registered code is a refusal too.
    [feedOf(()=>channel('attested'),()=>f.calls.some(c=>c.step==='read-report') ?
      channel('lost',{detail:'atls: timeout'}) : decision('allowed'),()=>decision('allowed')),'failed','passed'],
    // Events were missed in one stream: what it shows as accepted is not enough.
    [{...feedOf(()=>channel('attested'),()=>decision('allowed')),missed:source=>source==='gateway-a'},'unknown','passed'],
    // Missed after both were already seen.
    [(seen=>({...feedOf(()=>channel('attested'),()=>decision('allowed')),
      missed:source=>source==='guard-b' && f.calls.some(c=>c.step==='read-report') && ++seen>1}))(0),'passed','unknown'],
    // A refusal that arrives just after both were seen.
    [(seen=>feedOf(()=>channel('attested'),()=>decision('allowed'),()=>f.calls.some(c=>c.step==='read-report') && ++seen>2 ?
      decision('denied',{reason_code:'POL-DENIED'}) : decision('allowed')))(0),'passed','failed'],
    // The same when both were first seen at the last of the 31 looks (each asks the feed twice).
    [(seen=>feedOf(()=>channel('attested'),()=>{
      if (f.calls.some(c=>c.step==='read-report')) seen++;
      return seen>62 ? decision('denied',{reason_code:'POL-DENIED'}) :
        decision('allowed',seen>60 ? {} : {caller_spiffe_id:'spiffe://b/other'});
    }))(0),'passed','failed'],
    // A name as long as the feed's limit may be another peer's, cut short.
    [feedOf(()=>channel('attested',{detail:('binding_sha256=ab peer=spiffe://b/gateway '+'x'.repeat(512)).slice(0,512)}),
      ()=>decision('allowed')),'unknown','passed']]) {
    f=liveRun(t,{feed});
    await f.h.hook('reset');
    f.calls.length=0;
    const res=await f.h.hook('run');
    assert.equal(res.statusCode,503);
    assert.equal(res.body.error.code,'SCENARIO_RUN_UNCONFIRMED');
    const {run}=res.body.data.scenario;
    assert.equal(run.result,'unconfirmed');
    assert.deepEqual([run.steps[4].state,run.steps[5].state,run.steps[6].state],[channelState,decisionState,'passed']);
    assert.equal(JSON.parse(f.audit().trim().split('\n').at(-1)).runResult,'unconfirmed');
    assert.equal((await f.h.status()).scenarioState,'idle');
    t.mock.restoreAll();
  }
});

test('a failed step shows the reason and sentence, later steps do not run, and a reset is required',async t=>{
  const f=liveRun(t,{feed:feedOf(),errors:{'rotate-credential':{code:'HOOK-STEP-FAILED',detail:'private diagnostic',
    reason:'CRED-ISSUER-UNAVAILABLE',message:'The issuer did not answer.'}}});
  await f.h.hook('reset');
  const res=await f.h.hook('run');
  assert.equal(res.statusCode,503);
  const {run}=res.body.data.scenario;
  assert.equal(run.result,'failed');
  assert.deepEqual(states(run),['passed','failed',...Array(5).fill('not_run')]);
  assert.deepEqual([run.steps[1].reason,run.steps[1].message],['CRED-ISSUER-UNAVAILABLE','The issuer did not answer.']);
  assert.doesNotMatch(JSON.stringify(res.body)+f.audit(),/private diagnostic/);
  assert.equal((await f.h.status()).scenarioRecoveryRequired,true);
  t.mock.restoreAll();
  const g=liveRun(t,{feed:feedOf(()=>channel('attested'),()=>decision('denied',{reason_code:'POL-DENIED'})),
    errors:{'read-report':{code:'HOOK-STEP-FAILED',detail:'x',reason:'POL-DENIED',message:'The guard refused it.'}}});
  await g.h.hook('reset');
  const denied=(await g.h.hook('run')).body.data.scenario.run;
  assert.deepEqual(states(denied).slice(4),['passed','failed','failed']);
  assert.equal(denied.steps[5].reason,'POL-DENIED');
});

test('a channel already seen refused stops the journey before the report is asked for',async t=>{
  const f=liveRun(t,{feed:feedOf(()=>channel('refused',{reason_code:'CHAN-MEASUREMENT-MISMATCH'}),()=>channel('attested'))});
  await f.h.hook('reset');
  f.calls.length=0;
  const {run}=(await f.h.hook('run')).body.data.scenario;
  assert.equal(run.result,'failed');
  assert.deepEqual(states(run).slice(3),['passed','failed','not_run','not_run']);
  assert.equal(run.steps[4].reason,'CHAN-MEASUREMENT-MISMATCH');
  assert.ok(!f.names().includes('read-report'));
});

test('a journey that cannot remove its recovery marker has not passed',async t=>{
  const f=liveRun(t,{feed:feedOf(()=>channel('attested'),()=>decision('allowed'))});
  await f.h.hook('reset');
  const unlink=fs.unlinkSync;
  t.mock.method(fs,'unlinkSync',file=>{ if (file===f.recoveryFile) throw Error('read-only'); return unlink(file); });
  const res=await f.h.hook('run');
  assert.equal(res.statusCode,503);
  assert.equal((await f.h.status()).scenarioRun.result,'failed');
  assert.equal(JSON.parse(f.audit().trim().split('\n').at(-1)).failureCode,'SCENARIO_CHECKPOINT_UNAVAILABLE');
});

test('without a valid peer and caller to expect no live journey is offered, and reset still works',async t=>{
  for (const expected of [{},{gatewayPeer:'spiffe://b/gateway'},{...EXPECTED,guardCaller:'b/store'},{...EXPECTED,guardSource:'guard-c'}]) {
    const f=liveRun(t,{feed:feedOf(),expected});
    assert.equal((await f.h.hook('reset')).statusCode,200);
    assert.equal((await f.h.hook('run')).body.error.code,'SCENARIO_STEP_UNAVAILABLE');
    t.mock.restoreAll();
  }
});

test('a runner without the two live steps offers no live journey',async t=>{
  const h=harness(local(t).runtime());
  assert.equal((await h.status()).scenarioCanRun,false);
  await h.hook('reset');
  assert.equal((await h.hook('run')).body.error.code,'SCENARIO_STEP_UNAVAILABLE');
});
