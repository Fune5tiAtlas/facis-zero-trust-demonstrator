import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {createTspaClient, TrainError} from './tspa-client.mjs';

export function createServer(client, bridgeKey, {liveEnabled = false, now = Date.now} = {}) {
  if (typeof bridgeKey !== 'string' || bridgeKey.length < 32) throw new Error('TRAIN bridge key must contain at least 32 characters');
  const seen = new Map();
  function respond(res, status, data) {
    res.writeHead(status, {'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});
    res.end(JSON.stringify(data));
  }
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') return respond(res, 200, {status:'up', liveEnabled});
    if (req.method !== 'POST' || req.url !== '/v1/train/command') return respond(res, 404, {ok:false});
    let raw = '', size = 0;
    const chunks = [];
    try {
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 16384) return respond(res, 413, {ok:false,error:{code:'CFG-SCHEMA-INVALID', diagnostic:'body-too-large'}});
        chunks.push(chunk);
      }
      raw = Buffer.concat(chunks).toString('utf8');
      const signature = req.headers['x-train-signature'];
      const expected = crypto.createHmac('sha256', bridgeKey).update(raw).digest('hex');
      if (typeof signature !== 'string' || !/^[0-9a-f]{64}$/.test(signature) ||
          !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
        return respond(res, 401, {ok:false,error:{code:'CFG-NOT-AUTHORISED', diagnostic:'invalid-bridge-signature'}});
      }
      let envelope;
      try {
        envelope = JSON.parse(raw);
      } catch {
        return respond(res, 400, {ok:false,error:{code:'CFG-SCHEMA-INVALID'}});
      }
      if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
        return respond(res, 400, {ok:false,error:{code:'CFG-SCHEMA-INVALID'}});
      }
      for (const [key, until] of seen) if (until < now()) seen.delete(key);
      if (!Number.isSafeInteger(envelope.timestamp) || Math.abs(now() - envelope.timestamp) > 30000 ||
          typeof envelope.nonce !== 'string' || !/^[a-f0-9-]{36}$/.test(envelope.nonce) || seen.has(envelope.nonce)) {
        return respond(res, 401, {ok:false,error:{code:'CFG-NOT-AUTHORISED', diagnostic:'invalid-or-replayed-envelope'}});
      }
      if (seen.size >= 10000) return respond(res, 503, {ok:false,error:{diagnostic:'bridge-busy'}});
      seen.set(envelope.nonce, now() + 60000);
      const identity = envelope.identity;
      const readOnly = ['read','credential','status'].includes(envelope.operation);
      if (identity?.scope !== 'oidc-review' || envelope.csrfVerified !== true ||
          !['ztd-observer','ztd-operator'].includes(identity.role) ||
          !readOnly) {
        return respond(res, 403, {ok:false,error:{code:'CFG-NOT-AUTHORISED'}});
      }
      if (envelope.operation === 'status') return respond(res, 200, {ok:true,data:{train:{available:liveEnabled,state:liveEnabled?'configured':'blocked',diagnostic:liveEnabled?'configured':'live-disabled',canApply:false}}});
      if (!liveEnabled) return respond(res, 503, {ok:false,error:{diagnostic:'live-disabled'}});
      const result = await client.execute(envelope.operation);
      respond(res, 200, {ok:true,data:{train:{operation:envelope.operation,result,source:'TRAIN backend',...client.snapshot()}}});
    } catch (error) {
      let failure = {diagnostic:'request-failed'};
      if (error instanceof TrainError) {
        // Only registered codes are exposed as contract reasons.
        failure = error.code.startsWith('TRAIN_')
          ? {diagnostic:error.code.slice(6).toLowerCase().replaceAll('_', '-')}
          : {code:error.code};
      }
      respond(res, 502, {ok:false,error:failure,data:{train:client.snapshot()}});
    }
  });
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const readSecret = name => fs.readFileSync(process.env[name], 'utf8').trim();
  const client = createTspaClient({
    apiBase:process.env.TSPA_API_BASE,
    tokenURL:process.env.TRAIN_TOKEN_URL,
    clientId:process.env.TRAIN_CLIENT_ID,
    framework:process.env.TRAIN_FRAMEWORK,
    secret:readSecret('TRAIN_CLIENT_SECRET_FILE')
  });
  createServer(client, readSecret('TRAIN_BRIDGE_KEY_FILE'), {
    liveEnabled:process.env.TRAIN_LIVE_ENABLED === 'true'
  }).listen(Number(process.env.PORT || 3001), process.env.HOST || '0.0.0.0');
}
