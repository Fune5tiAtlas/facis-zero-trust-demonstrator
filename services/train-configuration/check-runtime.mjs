// Read-only in-pod diagnostics. Never creates, updates, initializes or deletes data.
import fs from 'node:fs';
import crypto from 'node:crypto';
const port = Number(process.env.PORT || 3001);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid backend port');
const origin = `http://127.0.0.1:${port}`;
function report(check, ok, code) {
  console.log(JSON.stringify({check, ok, code}));
}
try {
  const health = await fetch(origin + '/healthz', {signal:AbortSignal.timeout(5000)});
  const state = await health.json();
  if (!health.ok || state.status !== 'up') throw Error();
  report('liveness', true, 'BACKEND_UP');
  const key = fs.readFileSync(process.env.TRAIN_BRIDGE_KEY_FILE, 'utf8').trim();
  if (key.length < 32) throw Error();
  for (const operation of ['status', 'read', 'credential']) {
    const body = JSON.stringify({timestamp:Date.now(), nonce:crypto.randomUUID(), csrfVerified:true,
      identity:{scope:'oidc-review', role:'ztd-observer'}, operation, input:{}});
    const response = await fetch(origin + '/v1/train/command', {
      method:'POST', signal:AbortSignal.timeout(30000),
      headers:{'content-type':'application/json',
        'x-train-signature':crypto.createHmac('sha256', key).update(body).digest('hex')}, body
    });
    const result = await response.json();
    const ok = response.ok && result.ok === true &&
      (operation !== 'status' || result.data?.train?.available === true);
    const reason = result.error?.code || result.error?.diagnostic || result.data?.train?.diagnostic || (ok ? 'READ_COMPLETED' : 'CHECK_FAILED');
    report(operation, ok, typeof reason === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(reason) ? reason : 'CHECK_FAILED');
    if (!ok) { process.exitCode = 1; break; }
  }
} catch {
  report('runtime', false, 'CHECK_UNAVAILABLE');
  process.exitCode = 1;
}
