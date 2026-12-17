// The deployment side of IF-06 on the local demonstrator, separate from the ORCE adapter:
//   1. merges an open config PR only when it changes exactly one mapped file with a valid value for
//      a consumer this cluster runs, was never closed or reopened, carries an effective approval by
//      someone other than its author on its head commit, and its head is one commit on the current
//      config branch head. The merge is a fast-forward of the config branch to that head
//      (PATCH ref, force false): GitHub refuses it if the branch moved, so the reviewed baseline is
//      the one merged onto. Otherwise the PR is closed.
//   2. deploys every approved, merged config PR without a receipt, oldest merge first, at its merge
//      commit (the reviewed head itself), and only then writes the receipt {change_id, revision}
//      that the adapter's status() reads. A newer merge is therefore always applied last.
// One pass per run. ponytail: run one reconciler at a time (no cross-process lock).
//   GITHUB_TOKEN=<fork writer> KUBECONFIG=<kind> node scripts/governed-config/reconcile.mjs
import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const {githubRequest, approved, listAll, REPO, PREFIX, FILES} = require('../../flows/demonstrator/governed-publisher.cjs');
const kind = require('./kind.cjs');

const BASE = process.env.CONFIG_BASE || 'config/zt45-local';
if (!/^config\/[a-z0-9-]+$/.test(BASE)) throw Error('CFG-PUBLISHER-CONFIG');
const gh = githubRequest(process.env.GITHUB_TOKEN);
const r = (m, p, b) => gh(m, `/repos/${REPO}${p}`, b);
const all = p => listAll(r, p);
const log = (event, detail) => console.log(JSON.stringify({at:new Date().toISOString(), event, ...detail}));
const ours = pr => pr.base.ref === BASE && pr.head.ref.startsWith(PREFIX) && pr.head.repo?.full_name === REPO;
const idOf = pr => pr.head.ref.slice(PREFIX.length);
const pulls = async state => (await all(`/pulls?state=${state}&base=${BASE}`)).filter(ours);
const decoded = f => JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'));

// The single mapped file a PR modifies, as [kind, target, path], for a consumer this cluster runs.
async function mapped(pr) {
  const files = await all(`/pulls/${pr.number}/files`);
  if (files.length !== 1 || files[0].status !== 'modified') return undefined;
  const name = files[0].filename;
  const m = name === FILES['trust-zone']() ? ['trust-zone', 'zone', name] :
    name === FILES['policy-ref']('guard-b') ? ['policy-ref', 'guard-b', name] : undefined;
  return m && kind.supports(m[0], m[1]) ? m : undefined;
}
async function valid([kindName], value) {
  const keys = Object.keys(value).sort().join();
  if (kindName === 'trust-zone') return ['zone-a', 'zone-b'].includes(value.zone) && (keys === 'zone' || keys === 'framework,uuid,zone');
  return keys === 'bundle,revision' && await kind.registry(value.bundle, value.revision) === true;
}
// Never closed (before a merge) or reopened, one commit on its baseline, and the decision at merge.
async function eligible(pr) {
  const events = await all(`/issues/${pr.number}/events`);
  if (events.some(e => e.event === 'reopened' || (e.event === 'closed' && (!pr.merged_at || e.created_at < pr.merged_at)))) return false;
  const built = await r('GET', `/git/commits/${pr.head.sha}`);
  return built.parents.length === 1 && approved(pr, await all(`/pulls/${pr.number}/reviews`), events);
}
async function close(pr, code) {
  await r('POST', `/issues/${pr.number}/comments`, {body:`Closed by the reconciler: ${code}.`});
  await r('PATCH', `/pulls/${pr.number}`, {state:'closed'});
  log('closed', {pr:pr.number, code});
}

for (const pr of await pulls('open')) {
  if (!approved(pr, await all(`/pulls/${pr.number}/reviews`), await all(`/issues/${pr.number}/events`))) {
    log('awaiting-approval', {pr:pr.number}); continue;
  }
  if (!await eligible(pr)) { await close(pr, 'CFG-REVIEW-REJECTED'); continue; }
  const target = await mapped(pr);
  if (!target) { await close(pr, 'CFG-UNMAPPED-FILES'); continue; }
  if (!await valid(target, decoded(await r('GET', `/contents/${target[2]}?ref=${pr.head.sha}`)))) { await close(pr, 'CFG-VALUE-INVALID'); continue; }
  try {
    await r('PATCH', `/git/refs/heads/${BASE}`, {sha:pr.head.sha, force:false});   // fast-forward only
  } catch (e) {
    if (e.status === 422) { await close(pr, 'CFG-BASELINE-CHANGED'); continue; }
    throw e;
  }
  log('merged', {pr:pr.number, head:pr.head.sha});
}

// GitHub marks a fast-forwarded PR merged shortly after the ref moves.
let merged = [];
for (let i = 0; i < 15; i++) {
  merged = (await pulls('closed')).filter(pr => pr.merged_at);
  const heads = new Set(merged.map(pr => pr.head.sha));
  const head = (await r('GET', `/git/ref/heads/${BASE}`)).object.sha;
  const pending = (await pulls('open')).some(pr => pr.head.sha === head);
  if (!pending || heads.has(head)) break;
  await new Promise(done => setTimeout(done, 2000));
}
merged.sort((a, b) => a.merged_at.localeCompare(b.merged_at));
for (const pr of merged) {
  const id = idOf(pr);
  if (await kind.receipts(id)) continue;
  const target = await mapped(pr);
  if (pr.merge_commit_sha !== pr.head.sha) { log('refused-not-fast-forward', {pr:pr.number}); continue; }
  if (!await eligible(pr)) { log('refused-ineligible-merge', {pr:pr.number}); continue; }
  if (!target) { log('refused-unmapped-files', {pr:pr.number}); continue; }
  const value = decoded(await r('GET', `/contents/${target[2]}?ref=${pr.merge_commit_sha}`));
  if (!await valid(target, value)) { log('refused-invalid-value', {pr:pr.number}); continue; }
  try {
    kind.apply(target[0], target[1], value);
  } catch (e) { log('apply-failed', {pr:pr.number, error:e.message}); break; }   // keep the order: stop here
  const receipt = {change_id:id, revision:pr.merge_commit_sha,
    ...(target[0] === 'trust-zone' && value.framework ? {framework:value.framework, uuid:value.uuid} : {})};
  kind.writeReceipt(receipt);
  log('applied', {pr:pr.number, ...receipt, value});
}
