// Local host for the operator UI (ui/demonstrator/src) in front of the governed workflow, for the
// ZT-80 browser run. It stands in for the identity flow's HTTP boundary only: the session is a fixed
// local fixture (no OIDC login) with the role given at start, and every IF-06 command runs through
// scripts/governed-config/command.cjs, the same workflow, publisher, journal and validator as the
// scripted proof. Answers have the identity flow's shape ({ok, error:{code}, data}).
//   UI_ROLE=operator|observer UI_ADDRESS=127.0.0.1:18200 <command.cjs environment> node ui-host.mjs
// Open http://127.0.0.1:18200/facis-demo/ .
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const ui = path.join(here, '../../ui/demonstrator/src');
const validate = createRequire(import.meta.url)('./validator.cjs');
const role = process.env.UI_ROLE === 'observer' ? 'observer' : 'operator';
const [host, port] = (process.env.UI_ADDRESS || '127.0.0.1:18200').split(':');
const types = {'.html':'text/html', '.js':'text/javascript', '.css':'text/css', '.png':'image/png', '.svg':'image/svg+xml', '.woff2':'font/woff2'};

const command = (type, data) => new Promise(done => execFile(process.execPath, [path.join(here, 'command.cjs'), role, type, JSON.stringify(data)],
  {timeout:60000, maxBuffer:1 << 20}, (_, stdout) => {
    try { done(JSON.parse(stdout.trim().split('\n').pop())); } catch { done({status:503, code:'CFG-PROVIDER-UNAVAILABLE'}); }
  }));

http.createServer(async (req, res) => {
  const json = (status, body) => { res.writeHead(status, {'content-type':'application/json', 'cache-control':'no-store'}); res.end(JSON.stringify(body)); };
  const url = new URL(req.url, 'http://local');
  if (req.method === 'GET' && url.pathname === '/ztd/api/session') {
    return json(200, {mode:'oidc', state:'authenticated', username:`zt80-${role}`, role:`ztd-${role}`, scenarioMode:'disabled',
      scenarioState:'disabled', scenarioFixtures:false, scenarioLive:false, scenarioLocked:false, scenarioRecoveryRequired:false,
      scenarioResetRequired:false, governedConfigEnabled:true, canOperate:role === 'operator', csrf:'local-fixture'});
  }
  if (req.method === 'POST' && url.pathname === '/ztd/api/journey') {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    let p;
    try { p = JSON.parse(raw); } catch { return json(400, {ok:false, error:{code:'INVALID_COMMAND'}}); }
    if (p.type === 'config-preview') {
      if (role !== 'operator') return json(403, {ok:false, error:{code:'CFG-NOT-AUTHORISED'}});
      try { return json(200, {ok:true, data:{preview:validate(p.data), requested_by:`zt80-${role}`, applied:false}}); }
      catch (e) { return json(400, {ok:false, error:{code:e.code || 'CFG-SCHEMA-INVALID'}}); }
    }
    if (['config-submit', 'config-status', 'config-revert'].includes(p.type)) {
      const r = await command(p.type, p.data);
      console.log(JSON.stringify({at:new Date().toISOString(), role, type:p.type, status:r.status, code:r.code, change:r.data?.change?.change_id, progress:r.data?.progress}));
      return json(r.status, {ok:!r.code, ...(r.code ? {error:{code:r.code}} : {}), data:r.data});
    }
    return json(503, {ok:false, error:{code:'MODULE_OPERATION_FAILED'}});   // other modules are not part of this host
  }
  if (req.method === 'GET' && url.pathname === '/uibuilder/uibuilder.iife.min.js') { res.writeHead(200, {'content-type':'text/javascript'}); return res.end(''); }
  const rel = url.pathname.replace(/^\/facis-demo\/?/, '') || 'index.html';
  const file = path.join(ui, path.normalize(rel));
  if (!url.pathname.startsWith('/facis-demo') || !file.startsWith(ui + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  res.writeHead(200, {'content-type':types[path.extname(file)] || 'application/octet-stream'});
  fs.createReadStream(file).pipe(res);
}).listen(Number(port), host, () => console.log(JSON.stringify({msg:'ui host listening', address:`${host}:${port}`, role})));
