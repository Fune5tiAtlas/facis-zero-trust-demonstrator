'use strict';
// Private Node-RED settings module. Keep this file and the approved codecs
// outside the web root. One ORCE writer per recovery file, including rollouts.
const fs = require('node:fs');
const path = require('node:path');
const {randomUUID} = require('node:crypto');
const {setTimeout:sleep} = require('node:timers/promises');
const {createScenarioStepClient,createRunnerContracts,OPTIONAL_STEPS} = require('./scenario-step-client.mjs');
const invalid = (code = 'SCENARIO_CHECKPOINT_UNAVAILABLE') => {
  throw Object.assign(new Error(code),{code});
};
function withCheckpoint(operation) {
  try { return operation(); }
  catch { invalid(); }
}

// Keep just the recovery marker. Never persist OIDC IDs, usernames, credentials,
// request/response bodies or the provider's error messages.
function marker(data) {
  if (!data || data.version !== 1 || !['reset','revoke','run','participant-demo'].includes(data.action) ||
      !/^[a-f0-9]{64}$/.test(data.holder) || !/^[A-Za-z0-9_-]{43}$/.test(data.attemptId) ||
      !Number.isSafeInteger(data.at) || data.at < 0 ||
      (data.status !== undefined && data.status !== 0) ||
      (data.runId !== undefined && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(data.runId))) invalid();
  const {version,action,holder,attemptId,at,status,runId} = data;
  return {version,action,holder,attemptId,at,status,runId};
}

const LIVE_JOURNEY = ['registration','issued','presented','token','channel','decision','response'];
const FEED_TRIES = 30, FEED_WAIT_MS = 2000;
// What the feed shows so far of the channel and of the guard's decision. Only the expected peer and
// caller count as accepted, and a refusal counts over anything that says the opposite. When events may have
// been missed since then, a refusal may be among them: nothing is accepted.
function look(source, row, from, good, bad) {
  const events = source?.since(row.source,good==='attested' ? 'channel_state' : 'decision',from) || [];
  const seen = events.findLast(bad) || !source?.missed(row.source,from) &&
    events.findLast(e => e.payload.state===good && row.expects(e.payload) && (!row.asks || row.asks.test(e.payload.resource)));
  if (!seen) {
    if (row.state==='passed') Object.assign(row,{state:'running',at:undefined,requestId:undefined,detail:undefined});
    return;
  }
  const {state,reason_code:reason,detail,caller_spiffe_id:caller,resource} = seen.payload;
  Object.assign(row,{state:state===good ? 'passed' : 'failed',at:seen.ts,reason,
    requestId:seen.run_id + '/' + seen.seq,detail:caller ? caller + ' ' + resource : detail});
}
const lookChannel = (source,rows,from) => look(source,rows[4],from,'attested',
  // `lost` is a channel that failed without a registered code; `closed` is one that expired.
  e => ['refused','lost'].includes(e.payload.state));
const lookDecision = (source,rows,from) => look(source,rows[5],from,'allowed',
  // A denial before the caller is known (the guard writes not_evaluated) may be this run's.
  e => e.payload.state==='denied' && (!e.payload.caller_spiffe_id?.startsWith('spiffe://') || rows[5].expects(e.payload)));
// An event that does not arrive leaves its row UNKNOWN: a run is never passed on an assumption.
async function readFeed({feed,wait}, rows, from, called, tries) {
  const source = feed();
  for (let i=0,settled=false;;i++) {
    lookChannel(source,rows,from);
    lookDecision(source,rows,called);
    // Both there is not enough: one more look, for a refusal that arrives just after them.
    const both = rows[4].state==='passed' && rows[5].state==='passed';
    if (both && settled || !source || i>=tries && !both) break;
    settled = both;
    source.watch();
    await wait(FEED_WAIT_MS);
  }
  for (const row of rows.slice(4,6)) if (row.state==='running') Object.assign(row,{state:'unknown',reason:'VIS-STALE',
    message:'No event of this run from ' + row.source + ' reached the security feed.'});
}
// The live journey. Each row is one thing the viewer sees. The run's ID links the runner's calls; the two
// rows read from the security feed are matched by time. Kept here, not in the flow: exports stay small.
async function liveJourney({perform,runId,revoked,feed:binding,now,show,expected,done,wait = sleep}) {
  // A context store that is not in memory loses the feed's methods: then there is no feed.
  const feed = () => { try { const f=binding(); return typeof f?.since==='function' ? f : undefined; } catch { return undefined; } };
  const rows = LIVE_JOURNEY.map(id => ({id,state:'waiting'}));
  Object.assign(rows[4],{source:'gateway-a',matchedByTime:true});
  Object.assign(rows[5],{source:expected.guardSource,matchedByTime:true});
  // Not enumerable: what is expected is the operator's setting, not part of what is shown.
  Object.defineProperty(rows[4],'expects',{value:p => p.detail?.length<512 && // at 512 the feed may have cut the peer's name short
    p.detail.split(' ').includes('peer=' + expected.gatewayPeer)});
  Object.defineProperty(rows[5],'expects',{value:p => p.caller_spiffe_id===expected.guardCaller});
  // Only an allowed call of the report's own kind confirms the row; any denial of the caller counts against it.
  Object.defineProperty(rows[5],'asks',{value:/^POST https?:\/\/\S+\/demo$/});
  const journey = {runId,startedAt:new Date(now()).toISOString(),result:'running',steps:rows};
  show(journey);
  const begin = (row,...names) => Object.assign(row,{state:'running',requestId:names.map(n => runId + '-' + n).join(' ')});
  const pass = row => Object.assign(row,{state:'passed',at:new Date(now()).toISOString()});
  const stop = (row,reason,message) => Object.assign(row,{state:'failed',at:new Date(now()).toISOString(),reason,message});
  let from;
  const keepOpen = setInterval(() => feed()?.watch(),5000);
  try {
    for (let i=0; i<5 && feed() && !feed().watch(); i++) await wait(1000);
    from = now(); // once the streams are open, so their opening is not a gap in this run
    begin(rows[0],'reset-participant','observe-bootstrap');
    await perform('reset-participant',undefined,v => v?.state==='idle');
    await perform('observe-bootstrap',undefined,v => v==='ready');
    pass(rows[0]);
    begin(rows[1],'rotate-credential');
    await perform('rotate-credential',undefined,v => v===true);
    pass(rows[1]);
    begin(rows[2],'verify-revocation');
    await perform('verify-revocation',undefined,v => {
      if (v==='revoked') stop(rows[2],'CRED-REVOKED','The credential is revoked.');
      return v===(revoked ? 'revoked' : 'verified');
    });
    if (revoked) { journey.result='refused'; return; }
    pass(rows[2]);
    begin(rows[3],'retire-fixture-token','acquire-route');
    await perform('retire-fixture-token','participant-reader',v => v===true);
    await perform('acquire-route',undefined,v => {
      if (v?.outcome==='refused') stop(rows[3],v.cause || v.code,v.message);
      return v?.outcome==='activated';
    });
    pass(rows[3]);
    rows[4].state='running';
    lookChannel(feed(),rows,from);
    if (rows[4].state==='failed') throw Object.assign(new Error('SCENARIO_READBACK_MISMATCH'),{code:'SCENARIO_READBACK_MISMATCH'});
    rows[5].state='running';
    begin(rows[6],'read-report');
    const called = now();
    try { await perform('read-report',undefined,v => v?.outcome==='success'); }
    catch (error) {
      stop(rows[6],error.reason || error.runnerCode || error.code,error.message===error.code ? undefined : error.message);
      await readFeed({feed,wait},rows,from,called,5);
      throw error;
    }
    pass(rows[6]);
    await readFeed({feed,wait},rows,from,called,FEED_TRIES);
    done(); // the recovery marker goes first: a run that cannot remove it has not passed
    journey.result=rows.every(row => row.state==='passed') ? 'passed' : 'unconfirmed';
    return journey.result==='passed' ? undefined : 'SCENARIO_RUN_UNCONFIRMED';
  } catch (error) {
    for (const row of rows) if (row.state==='running')
      stop(row,error.reason || error.runnerCode || error.code || 'SCENARIO_STEP_FAILED',error.message===error.code ? undefined : error.message);
    journey.result='failed';
    throw error;
  } finally {
    clearInterval(keepOpen);
    for (const row of rows) if (row.state==='waiting') row.state='not_run';
    journey.finishedAt=new Date(now()).toISOString();
  }
}

function syncDirectory(directory) {
  if (process.platform === 'win32') return;
  const fd = fs.openSync(directory,'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

module.exports = function createScenarioRuntime({baseURL,contracts,getBearerToken,timeoutMs,bootstrapTimeoutMs,rotationTimeoutMs,recoveryFile,expected}) {
  if (typeof recoveryFile !== 'string' || !path.isAbsolute(recoveryFile)) invalid();
  const dir = path.dirname(recoveryFile);
  const requireAcquisition = Boolean(contracts?.['acquire-route']);
  // Without the peer and the caller to expect, the feed's events prove nothing about a run.
  const canRun = OPTIONAL_STEPS.every(name => contracts?.[name]) && Boolean(expected);
  const step = createScenarioStepClient({baseURL,contracts,getBearerToken,timeoutMs,bootstrapTimeoutMs,rotationTimeoutMs});
  let epoch = 0, held = false;
  function read() {
    fs.accessSync(dir,fs.constants.R_OK | fs.constants.W_OK);
    const stat = fs.lstatSync(recoveryFile,{throwIfNoEntry:false});
    if (!stat) return null;
    if (!stat.isFile() || stat.size > 2048) invalid();
    return marker(JSON.parse(fs.readFileSync(recoveryFile,'utf8')));
  }
  function write(data) {
    if (data === null) {
      fs.unlinkSync(recoveryFile);
    } else {
      const line = JSON.stringify(marker(data)) + '\n';
      const temp = path.join(dir,'.scenario-' + randomUUID());
      const fd = fs.openSync(temp,'wx',0o600);
      try {
        try { fs.writeFileSync(fd,line); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        fs.renameSync(temp,recoveryFile);
      } finally { fs.rmSync(temp,{force:true}); }
    }
    syncDirectory(dir);
  }

  // A hot redeploy cannot take over an in-flight hook or a governed change.
  // A fresh binding invalidates callbacks from the prior flow instance.
  return Object.freeze({mode:'live',bind() {
    if (held) invalid();
    const id = ++epoch, recovery = withCheckpoint(read);
    function acquire() {
      if (held || id !== epoch) return null;
      held = true;
      let active = true;
      return () => { if (active) { held = false; active = false; } };
    }
    const check = () => { if (!held || id !== epoch) invalid(); };
    const checkpoint = data => { check(); withCheckpoint(() => write(data)); };
    return Object.freeze({recovery,acquire,requireAcquisition,checkpoint,
      journey:canRun ? options => liveJourney({...options,expected,done:() => checkpoint(null)}) : undefined,
      step(name,value,context) { check(); return step(name,value,context); }
    });
  }});
};

// Production binding for the Zone A runner. Use one writer on persistent
// storage. The generation high-water mark must survive resets and rollbacks.
function configureRunner({baseURL,tokenFile,recoveryFile,statusCacheSeconds = 60,gatewayPeer,guardCaller,guardSource = 'guard-b'}) {
  // The eight-operation integration waits locally. Its TTL must be confirmed
  // against the runner before rollout. There is no TTL discovery endpoint.
  if (statusCacheSeconds !== 60) invalid('SCENARIO_CONFIG_INVALID');
  if (![tokenFile,recoveryFile].every(p => typeof p === 'string' && path.isAbsolute(p)) ||
      [recoveryFile,recoveryFile+'.generation'].some(p => path.resolve(p) === path.resolve(tokenFile)))
    invalid('SCENARIO_CONFIG_INVALID');
  // A wrong or missing one only withdraws the live journey: reset and revoke must stay available.
  const expected = [gatewayPeer,guardCaller].every(id => /^spiffe:\/\/[a-z0-9._-]+\/[A-Za-z0-9._\/-]+$/.test(id)) &&
    ['guard-a','guard-b'].includes(guardSource) ? {gatewayPeer,guardCaller,guardSource} : undefined;
  const counter = recoveryFile+'.generation';
  const directory = path.dirname(counter);
  // Provision with 0 for a new runner, or its last committed high-water mark.
  // Never silently recreate a missing counter after a restart.
  function lastGeneration() {
    const stat = fs.lstatSync(counter);
    if (!stat.isFile() || stat.size > 32) invalid();
    const raw = fs.readFileSync(counter,'utf8').trim();
    if (!/^(0|[1-9][0-9]*)$/.test(raw) || !Number.isSafeInteger(Number(raw)+1)) invalid();
    return Number(raw);
  }
  withCheckpoint(lastGeneration);
  function reserveGeneration() {
    const generation = lastGeneration()+1;
    const temp = path.join(directory,'.generation-'+randomUUID());
    const fd = fs.openSync(temp,'wx',0o600);
    try {
      try { fs.writeFileSync(fd,String(generation)+'\n'); fs.fsyncSync(fd); }
      finally { fs.closeSync(fd); }
      fs.renameSync(temp,counter);
      syncDirectory(directory);
    } finally { fs.rmSync(temp,{force:true}); }
    return generation;
  }
  function getBearerToken() {
    try {
      const stat = fs.statSync(tokenFile);
      if (!stat.isFile() || stat.size > 8194) invalid('SCENARIO_AUTH_UNCONFIGURED');
      const value = fs.readFileSync(tokenFile,'utf8').trim();
      if (value.length > 8192 || !/^[A-Za-z0-9\-._~+/]+=*$/.test(value)) invalid('SCENARIO_AUTH_UNCONFIGURED');
      return value;
    } catch { invalid('SCENARIO_AUTH_UNCONFIGURED'); }
  }
  // Validate the mount now, then re-read it for every request after rotation.
  getBearerToken();
  // The runner allows 30s for backend requests, 120s for bootstrap and 4 minutes for the new
  // credential to reach its mount.
  // Leave room for the durable receipt and transport within the 420s UI budget.
  return module.exports({baseURL,recoveryFile,timeoutMs:45000,bootstrapTimeoutMs:150000,rotationTimeoutMs:285000,
    contracts:createRunnerContracts({reserveGeneration}),getBearerToken,expected});
}

// Evaluate the settings entry once. Each flow bind shares the same epoch and
// lease. A bad deployment setting must leave unrelated flows loadable.
module.exports.forRunner = function forRunner(options) {
  try { return configureRunner(options); }
  catch (error) {
    const code = ['SCENARIO_CHECKPOINT_UNAVAILABLE','SCENARIO_AUTH_UNCONFIGURED'].includes(error?.code)
      ? error.code : 'SCENARIO_CONFIG_INVALID';
    return Object.freeze({mode:'unavailable',code});
  }
};
