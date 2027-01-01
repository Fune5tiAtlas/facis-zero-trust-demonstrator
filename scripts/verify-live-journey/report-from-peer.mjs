// The two-zone proof's stand-in for the runner's Participant address (two-zones.sh), a container of the
// runner's own pod, so what it forwards keeps the runner's identity. /reset and /state go to the zone's
// Participant. POST /demo waits here until the proof has sent that one request from the peer zone's caller:
// GET /pending on the second port hands it out once, POST /answer brings back what the caller received. One
// request at a time, no retry and no way to the Participant for it from here. Only for this proof.
// Environment: PARTICIPANT, PORT (the runner's, loopback), DRIVER_PORT (the proof's port-forward, loopback).
import http from 'node:http';

const {PARTICIPANT, PORT = '8086', DRIVER_PORT = '8087', WAIT_MS = '28000'} = process.env;
let held;
const body = async req => { const parts = []; for await (const p of req) parts.push(p); return Buffer.concat(parts); };
const json = (res, status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value));

const runner = http.createServer(async (req, res) => {
  const route = req.method + ' ' + req.url;
  const sent = await body(req);
  if (route === 'POST /reset' || route === 'GET /state') {
    const headers = Object.fromEntries(['accept', 'x-request-id', 'x-correlation-id'].filter(h => req.headers[h]).map(h => [h, req.headers[h]]));
    try {
      const r = await fetch(PARTICIPANT + req.url, {method: req.method, headers, redirect: 'manual'});
      return res.writeHead(r.status, {'content-type': r.headers.get('content-type') || 'application/json'}).end(Buffer.from(await r.arrayBuffer()));
    } catch { return json(res, 502, {error: 'participant unreachable'}); }
  }
  if (route !== 'POST /demo') return json(res, 404, {error: 'not found'});
  if (held) return json(res, 409, {error: 'a report is already waiting'});
  const mine = held = {id: req.headers['x-request-id'], body: sent.toString(), res, given: false};
  const timer = setTimeout(() => end(504, {error: 'the peer zone did not answer'}), Number(WAIT_MS));
  function end(status, value) { clearTimeout(timer); if (held === mine) held = undefined; if (!res.writableEnded) json(res, status, value); }
  mine.end = end;
  res.on('close', () => { clearTimeout(timer); if (held === mine) held = undefined; });
});
const driver = http.createServer(async (req, res) => {
  const sent = await body(req);
  if (req.method === 'GET' && req.url === '/pending') {
    if (!held || held.given) return res.writeHead(204).end();
    held.given = true;
    return json(res, 200, {id: held.id, body: held.body});
  }
  if (req.method !== 'POST' || req.url !== '/answer') return json(res, 404, {error: 'not found'});
  let a;
  try { a = JSON.parse(sent); } catch { return json(res, 400, {error: 'not JSON'}); }
  if (!held?.given || a.id !== held.id || !Number.isInteger(a.status) || a.status < 200 || a.status > 599) return json(res, 409, {error: 'not the request that waits'});
  held.end(a.status, a.body);
  return json(res, 200, {ok: true});
});
runner.listen(Number(PORT), '127.0.0.1');
driver.listen(Number(DRIVER_PORT), '127.0.0.1');
