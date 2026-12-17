// The deployment side of IF-06 on the local demonstrator, separate from the ORCE adapter:
//   1. merges an open config PR only after an approval by someone other than its author on its
//      head commit, and only when that head is one commit on the current config branch head
//      (otherwise it closes the PR: the baseline changed);
//   2. applies each approved, merged config PR at its merge commit to the running cluster and only
//      then writes the receipt {change_id, revision} the adapter's status() reads.
// One pass per run.
//   GITHUB_TOKEN=<from the keyring> KUBECONFIG=<kind> node scripts/governed-config/reconcile.mjs
import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const {githubRequest, approved, REPO, PREFIX, FILES} = require('../../flows/demonstrator/governed-publisher.cjs');
const kind = require('./kind.cjs');

const BASE = process.env.CONFIG_BASE || 'config/zt45-local';
const gh = githubRequest(process.env.GITHUB_TOKEN);
const r = (m, p, b) => gh(m, `/repos/${REPO}${p}`, b);
const log = (event, detail) => console.log(JSON.stringify({at:new Date().toISOString(), event, ...detail}));
const ours = pr => pr.base.ref === BASE && pr.head.ref.startsWith(PREFIX) && pr.head.repo?.full_name === REPO;
const idOf = pr => pr.head.ref.slice(PREFIX.length);

const pulls = async state => (await r('GET', `/pulls?state=${state}&base=${BASE}&per_page=100`)).filter(ours);

for (const pr of await pulls('open')) {
  if (!approved(pr, await r('GET', `/pulls/${pr.number}/reviews`))) { log('awaiting-approval', {pr:pr.number}); continue; }
  const head = (await r('GET', `/git/ref/heads/${BASE}`)).object.sha;
  const commit = await r('GET', `/git/commits/${pr.head.sha}`);
  if (commit.parents.length !== 1 || commit.parents[0].sha !== head) {
    await r('POST', `/issues/${pr.number}/comments`, {body:'Closed by the reconciler: CFG-BASELINE-CHANGED (the config branch moved).'});
    await r('PATCH', `/pulls/${pr.number}`, {state:'closed'});
    log('closed-stale', {pr:pr.number});
    continue;
  }
  const m = await r('PUT', `/pulls/${pr.number}/merge`, {sha:pr.head.sha, merge_method:'merge',
    commit_title:`Apply configuration change ${idOf(pr)}`});
  log('merged', {pr:pr.number, merge_commit:m.sha});
}

const merged = (await pulls('closed')).filter(pr => pr.merged_at).sort((a, b) => a.merged_at.localeCompare(b.merged_at));
for (const pr of merged) {
  const id = idOf(pr);
  if (await kind.receipts(id).catch(() => undefined)) continue;
  if (!approved(pr, await r('GET', `/pulls/${pr.number}/reviews`))) { log('refused-unapproved-merge', {pr:pr.number}); continue; }
  const changed = (await r('GET', `/pulls/${pr.number}/files`)).map(f => f.filename);
  const [kindName, target] = changed.length === 1 && changed[0] === FILES['trust-zone']() ? ['trust-zone', 'zone'] :
    (/^demonstrator\/config\/policy-(guard-[ab])\.json$/.exec(changed[0]) && changed.length === 1) ?
      ['policy-ref', changed[0].match(/guard-[ab]/)[0]] : [];
  if (!kindName) { log('refused-unmapped-files', {pr:pr.number, changed}); continue; }
  const f = await r('GET', `/contents/${changed[0]}?ref=${pr.merge_commit_sha}`);
  const value = JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'));
  try { kind.apply(kindName, target, value); } catch (e) { log('apply-failed', {pr:pr.number, error:e.message}); continue; }
  const receipt = {change_id:id, revision:pr.merge_commit_sha,
    ...(kindName === 'trust-zone' ? {framework:value.framework, uuid:value.uuid} : {})};
  kind.writeReceipt(receipt);
  log('applied', {pr:pr.number, ...receipt, value});
}
