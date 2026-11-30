import assert from 'node:assert/strict';
import {createHmac, randomBytes, randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import http from 'node:http';
import {once} from 'node:events';
import test from 'node:test';
import {createServer} from './server.mjs';
import {createTspaClient, validateIssuer} from './tspa-client.mjs';

const jsonFile = path => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const payloads = ['tsp-v1.json', 'tsp-v2.json'].map(name =>
  jsonFile('../../scripts/verify-tspa-api/payloads/' + name));
const registry = jsonFile('../../docs/contracts/reason-codes.json');
const key = randomBytes(32).toString('hex');
const framework = 'test.example';
const operator = 'ztd-operator';
const observer = 'ztd-observer';

async function listen(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    return new Promise(resolve => server.close(resolve));
  });
  return 'http://127.0.0.1:' + server.address().port;
}

async function startBackend(t, liveEnabled = true) {
  const operations = [];
  const client = {
    async execute(operation) { operations.push(operation); return []; },
    snapshot() { return {saved:null, stale:false, uncertain:false}; }
  };
  const url = await listen(t, createServer(client, key, {liveEnabled}));
  return {url, operations};
}

function envelope(operation = 'read', role = observer) {
  return {operation, input:{}, identity:{scope:'oidc-review', role}, csrfVerified:true,
    timestamp:Date.now(), nonce:randomUUID()};
}

function command(url, message, signedWith = key) {
  const body = JSON.stringify(message);
  const headers = {'content-type':'application/json'};
  if (signedWith !== null) {
    headers['x-train-signature'] = createHmac('sha256', signedWith).update(body).digest('hex');
  }
  return fetch(url + '/v1/train/command', {method:'POST', body, headers});
}

async function expectRefusal(response, status, code) {
  assert.equal(response.status, status);
  assert.equal((await response.json()).error.code, code);
  assert.ok(registry.families[code.split('-')[0]].codes[code]);
}

async function upstreamFixture(t) {
  const state = {requests:[], payload:payloads[0], mode:'ok'};
  const url = await listen(t, http.createServer((req, res) => {
    state.requests.push([req.method, req.url]);
    res.setHeader('content-type', 'application/json');
    if (req.method === 'POST' && req.url === '/token') {
      return res.end(JSON.stringify({access_token:'test-token', expires_in:300, token_type:'Bearer'}));
    }
    if (req.method !== 'GET' || req.headers.authorization !== 'Bearer test-token') {
      res.writeHead(401);
      return res.end('{}');
    }
    if (state.mode === 'empty') return res.end();
    if (state.mode === 'forbidden') {
      res.writeHead(403);
      return res.end('internal upstream detail');
    }
    if (req.url === '/tspa/' + framework + '/vc/trust-list') {
      return res.end(JSON.stringify({type:['VerifiableCredential'], issuer:'did:web:test.example'}));
    }
    if (req.url !== '/tspa/' + framework + '/trust-list') {
      res.writeHead(404);
      return res.end('{}');
    }
    res.end(JSON.stringify({TrustServiceStatusList:{
      FrameworkInformation:{FrameworkName:{Name:framework}},
      TrustServiceProviderList:{TrustServiceProvider:[state.payload.TrustServiceProvider]}
    }}));
  }));
  const client = createTspaClient({apiBase:url + '/tspa', tokenURL:url + '/token',
    clientId:'test-client', secret:'test-only', framework});
  return {client, state};
}

test('both reference issuer payloads pass validation', () => {
  for (const payload of payloads) assert.deepEqual(validateIssuer(payload), payload);
});

test('incomplete issuer payload fails validation', () => {
  assert.throws(() => validateIssuer({TrustServiceProvider:{UUID:'a'}}), {code:'TRAIN_INPUT_INVALID'});
});

test('invalid upstream configuration is rejected', () => {
  assert.throws(() => createTspaClient({apiBase:'file:///tmp'}), {code:'TRAIN_CONFIGURATION_INVALID'});
});

test('short bridge keys are refused at startup', () => {
  assert.throws(() => createServer({}, 'short'), /bridge key/);
});

test('live access is disabled by default and health remains available', async t => {
  const url = await listen(t, createServer({}, key));
  assert.deepEqual(await (await fetch(url + '/healthz')).json(), {status:'up', liveEnabled:false});
  const response = await command(url, envelope());
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error.diagnostic, 'live-disabled');
});

test('unsigned and incorrectly signed commands are refused', async t => {
  const {url} = await startBackend(t);
  for (const signer of [null, 'different-test-key']) {
    await expectRefusal(await command(url, envelope(), signer), 401, 'CFG-NOT-AUTHORISED');
  }
});

test('both roles can read; neither can invoke mutations or advertise apply', async t => {
  const {url, operations} = await startBackend(t);
  for (const role of [observer, operator]) {
    assert.equal((await command(url, envelope('read', role))).status, 200);
    const status = await (await command(url, envelope('status', role))).json();
    assert.equal(status.data.train.canApply, false);
    for (const operation of ['create', 'update', 'delete']) {
      await expectRefusal(await command(url, envelope(operation, role)), 403, 'CFG-NOT-AUTHORISED');
    }
  }
  assert.deepEqual(operations, ['read', 'read']);
});

test('signed requests still require the expected scope, role and CSRF assertion', async t => {
  const {url} = await startBackend(t);
  for (const changes of [{csrfVerified:false}, {identity:{scope:'other', role:operator}},
    {identity:{scope:'oidc-review', role:'other'}}]) {
    await expectRefusal(await command(url, {...envelope(), ...changes}), 403, 'CFG-NOT-AUTHORISED');
  }
});

test('expired assertions and duplicate nonces are refused', async t => {
  const {url} = await startBackend(t);
  const message = envelope();
  assert.equal((await command(url, message)).status, 200);
  await expectRefusal(await command(url, message), 401, 'CFG-NOT-AUTHORISED');
  await expectRefusal(await command(url, {...envelope(), timestamp:Date.now() - 60000}), 401, 'CFG-NOT-AUTHORISED');
});

test('oversized commands fail before dispatch', async t => {
  const {url, operations} = await startBackend(t);
  await expectRefusal(await command(url, {...envelope(), input:{text:'x'.repeat(17000)}}), 413, 'CFG-SCHEMA-INVALID');
  assert.deepEqual(operations, []);
});

test('published entries and the credential use GET and reuse the access token', async t => {
  const {client, state} = await upstreamFixture(t);
  for (const payload of payloads) {
    state.payload = payload;
    assert.deepEqual((await client.execute('read')).issuers, [payload]);
  }
  assert.equal((await client.execute('credential')).signatureValidation, 'Not performed');
  assert.deepEqual(state.requests, [['POST', '/token'], ['GET', '/tspa/test.example/trust-list'],
    ['GET', '/tspa/test.example/trust-list'], ['GET', '/tspa/test.example/vc/trust-list']]);
});

test('unsupported client operations never reach the upstream service', async t => {
  const {client, state} = await upstreamFixture(t);
  for (const operation of ['create', 'update', 'delete', 'unknown']) {
    await assert.rejects(client.execute(operation, {payload:payloads[0]}), {code:'CFG-NOT-AUTHORISED'});
  }
  assert.deepEqual(state.requests, []);
});

test('empty and forbidden upstream responses fail without exposing raw details', async t => {
  const {client, state} = await upstreamFixture(t);
  const url = await listen(t, createServer(client, key, {liveEnabled:true}));
  for (const [mode, diagnostic] of [['empty', 'empty-response'], ['forbidden', 'forbidden']]) {
    state.mode = mode;
    const response = await command(url, envelope());
    assert.equal(response.status, 502);
    assert.deepEqual((await response.json()).error, {diagnostic});
  }
});

test('a failed refresh preserves the last published snapshot and marks it stale', async t => {
  const {client, state} = await upstreamFixture(t);
  const saved = await client.execute('read');
  state.mode = 'empty';
  await assert.rejects(client.execute('read'));
  assert.deepEqual(client.snapshot(), {saved, stale:true, uncertain:false});
  state.mode = 'ok';
  await client.execute('read');
  assert.equal(client.snapshot().stale, false);
});
