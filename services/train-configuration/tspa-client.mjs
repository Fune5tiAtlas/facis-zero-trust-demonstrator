import fs from 'node:fs';
const shape = JSON.parse(fs.readFileSync(new URL('./issuer-shape.json', import.meta.url)));
export class TrainError extends Error {
  constructor(code, fields = {}) { super(code); this.code = code; this.fields = fields; }
}
const object = v => v && typeof v === 'object' && !Array.isArray(v);
const reject = (code, fields) => { throw new TrainError(code, fields); };
export function validateIssuer(value) {
  const errors = {};
  function walk(v, model, path) {
    if (Array.isArray(model)) {
      if (!Array.isArray(v) || !v.length || v.length > 50) { errors[path] = 'Enter 1 to 50 items.'; return; }
      v.forEach((item, i) => walk(item, model[0], `${path}.${i}`));
    } else if (object(model)) {
      if (!object(v)) { errors[path] = 'Required object.'; return; }
      for (const key of Object.keys(model)) walk(v[key], model[key], path ? `${path}.${key}` : key);
      for (const key of Object.keys(v)) if (!Object.hasOwn(model, key)) errors[`${path}.${key}`] = 'Unsupported field.';
    } else if (typeof v !== 'string' || !v.trim() || v.length > 2048 || /[\u0000-\u001f]/.test(v)) {
      errors[path] = 'Enter a nonempty string up to 2048 characters.';
    }
  }
  walk(value, shape, '');
  const id = value?.TrustServiceProvider?.UUID;
  // Historical example IDs are not RFC UUIDs; retain documented stable identifier compatibility.
  if (typeof id !== 'string' || !/^[a-zA-Z0-9-]{1,128}$/.test(id)) errors['TrustServiceProvider.UUID'] = 'Invalid stable identifier.';
  if (Object.keys(errors).length) reject('TRAIN_INPUT_INVALID', errors);
  return value;
}
function configurationURL(value) {
  let u;
  try { u = new URL(value); } catch { reject('TRAIN_CONFIGURATION_INVALID'); }
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.search || u.hash) reject('TRAIN_CONFIGURATION_INVALID');
  return u.toString().replace(/\/$/, '');
}
export function createTspaClient(settings, {fetchImpl = fetch, now = Date.now} = {}) {
  const base = configurationURL(settings.apiBase);
  const tokenURL = configurationURL(settings.tokenURL);
  const framework = settings.framework;
  if (typeof framework !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(framework)) reject('TRAIN_CONFIGURATION_INVALID');
  if (!settings.clientId || typeof settings.secret !== 'string' || !settings.secret) reject('TRAIN_CONFIGURATION_INVALID');
  const fw = encodeURIComponent(framework);
  let cached = null, acquiring = null, busy = false;
  let saved = null, stale = false;
  async function request(url, options, tokenRequest = false) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), settings.timeoutMs || 5000);
    try {
      const response = await fetchImpl(url, {...options, signal:controller.signal, redirect:'error'});
      let raw = '', size = 0;
      const chunks = [];
      if (response.body) for await (const chunk of response.body) {
        size += chunk.length;
        if (size > 65536) { controller.abort(); reject('TRAIN_RESPONSE_TOO_LARGE'); }
        chunks.push(Buffer.from(chunk));
      }
      raw = Buffer.concat(chunks).toString('utf8');
      if (!response.ok) {
        if (response.status === 401) { cached = null; reject(tokenRequest ? 'TOK-CLIENT-INVALID' : 'TOK-INVALID'); }
        if (response.status === 403) reject('TRAIN_FORBIDDEN');
        if (response.status === 404) reject('TRAIN_LIST_MISSING');
        if (response.status === 400) reject('TRAIN_UPSTREAM_VALIDATION_FAILED');
        reject(tokenRequest ? 'TRAIN_TOKEN_FAILED' : 'TRAIN_SERVICE_UNAVAILABLE');
      }
      if (!raw.trim()) reject('TRAIN_EMPTY_RESPONSE');
      let parsed;
      try { parsed = JSON.parse(raw); } catch { reject('TRAIN_RESPONSE_INVALID'); }
      if (parsed?.error || parsed?.MapN?.error || Number(parsed?.status) >= 400 || Number(parsed?.MapN?.status) >= 400) reject('TRAIN_UPSTREAM_VALIDATION_FAILED');
      return parsed;
    } catch (error) {
      if (error instanceof TrainError) throw error;
      reject(controller.signal.aborted ? 'TRAIN_TIMEOUT' : 'TRAIN_SERVICE_UNAVAILABLE');
    } finally { clearTimeout(timer); }
  }
  async function token() {
    if (cached && cached.until > now() + 5000) return cached.value;
    if (!acquiring) acquiring = (async () => {
      const data = await request(tokenURL, {
        method:'POST', headers:{'content-type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({grant_type:'client_credentials', client_id:settings.clientId, client_secret:settings.secret}).toString()
      }, true);
      if (typeof data.access_token !== 'string' || !data.access_token ||
          !Number.isFinite(data.expires_in) || data.expires_in <= 5 ||
          String(data.token_type).toLowerCase() !== 'bearer') reject('TRAIN_TOKEN_RESPONSE_INVALID');
      cached = {value:data.access_token, until:now() + data.expires_in * 1000};
      return cached.value;
    })().finally(() => { acquiring = null; });
    return acquiring;
  }
  // Preserve nesting, but only return fields in the documented public model.
  function project(v, model) {
    if (Array.isArray(model)) return Array.isArray(v) ? v.map(item => project(item, model[0])) : [];
    if (object(model)) return Object.fromEntries(Object.keys(model).filter(k => Object.hasOwn(v || {}, k)).map(k => [k, project(v[k], model[k])]));
    return typeof v === 'string' ? v.slice(0, 2048) : '';
  }
  function entries(list) {
    const root = list?.TrustServiceStatusList;
    if (!object(root) || root.FrameworkInformation?.FrameworkName?.Name !== framework) reject('TRAIN_RESPONSE_INVALID');
    const result = root.TrustServiceProviderList?.TrustServiceProvider || [];
    if (!Array.isArray(result) || result.length > 100) reject('TRAIN_RESPONSE_INVALID');
    return result;
  }
  async function read() {
    const list = await request(`${base}/${fw}/trust-list`, {
      headers:{accept:'application/json', authorization:'Bearer ' + await token()}
    });
    const providers = entries(list);
    try {
      for (const provider of providers) validateIssuer(project({TrustServiceProvider:provider}, shape));
    } catch { reject('TRAIN_RESPONSE_INVALID'); }
    saved = {framework, status:'available', observedAt:new Date(now()).toISOString(), issuers:providers.map(v => project({TrustServiceProvider:v}, shape))};
    stale = false;
    return structuredClone(saved);
  }
  async function credential() {
    const vc = await request(`${base}/${fw}/vc/trust-list`, {
      headers:{accept:'application/json', authorization:'Bearer ' + await token()}
    });
    if (!object(vc) || !Array.isArray(vc.type) || !vc.type.includes('VerifiableCredential')) reject('TRAIN_RESPONSE_INVALID');
    return {
      issuer:typeof vc.issuer === 'string' ? vc.issuer.slice(0,2048) : '',
      issuanceDate:typeof vc.issuanceDate === 'string' ? vc.issuanceDate.slice(0,80) : '',
      expirationDate:typeof vc.expirationDate === 'string' ? vc.expirationDate.slice(0,80) : '',
      signatureValidation:'Not performed',
      expiry:!vc.expirationDate || !Number.isFinite(Date.parse(vc.expirationDate)) ? 'Unknown' : Date.parse(vc.expirationDate) <= now() ? 'Expired' : 'Date in future; not independently validated'
    };
  }
  async function execute(operation) {
    if (!['read', 'credential'].includes(operation)) reject('CFG-NOT-AUTHORISED');
    if (busy) reject('TRAIN_REQUEST_PENDING');
    busy = true;
    try {
      return operation === 'read' ? await read() : await credential();
    } catch (error) {
      stale = Boolean(saved);
      throw error;
    } finally {
      busy = false;
    }
  }
  return {execute, snapshot:() => ({saved:structuredClone(saved), stale, uncertain:false})};
}
