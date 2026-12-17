// The deployment side of IF-06 on the local demonstrator, separate from the ORCE adapter:
//   1. merges an open config PR only when it changes exactly one mapped file, was never closed,
//      carries an effective approval by someone other than its author on its head commit, and its
//      head is one commit on the current config branch head (otherwise it closes the PR);
//   2. applies the newest approved, merged config PR at its merge commit to the running cluster,
//      only if that merge's first parent is the baseline the PR was built on, and only then writes
//      the receipt {change_id, revision} the adapter's status() reads.
// One pass per run. ponytail: run one reconciler at a time (no cross-process lock).
//   GITHUB_TOKEN=<from the keyring> KUBECONFIG=<kind> node scripts/governed-config/reconcile.mjs
// CONSUMER names the module that maps files to settings and applies them (default ./kind.cjs, the
// guard-b policy on kind; ./local.cjs for the local services of scripts/governed-config/local-up.sh).
// CONFIG_PREFIX is the head-branch prefix, APPROVERS an optional comma list of the only logins whose
// approval counts.
// ponytail: one page of 100 PRs/reviews; paginate if the config branch ever sees more.
import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const {githubRequest, approved: approvedBy, REPO} = require('../../flows/demonstrator/governed-publisher.cjs');
const kind = require(process.env.CONSUMER || './kind.cjs');

const BASE = process.env.CONFIG_BASE || 'config/zt45-local';
const PREFIX = process.env.CONFIG_PREFIX || 'config/zt45/';
// The local consumer fixes its own approver list and refuses another; the default keeps the env list.
const APPROVERS = typeof kind.approversFrom === 'function' ? kind.approversFrom(process.env.APPROVERS) :
  process.env.APPROVERS ? process.env.APPROVERS.split(',') : undefined;
const approved = (pr, reviews) => approvedBy(pr, reviews, APPROVERS);
if (!/^config\/[a-z0-9-]+$/.test(BASE) || !/^config\/[a-z0-9-]+\/$/.test(PREFIX)) throw Error('CFG-PUBLISHER-CONFIG');
// Another consumer than the original guard-b proof must name its independent reviewers.
if (process.env.CONSUMER && !APPROVERS) throw Error('CFG-PUBLISHER-CONFIG');
const gh = githubRequest(process.env.GITHUB_TOKEN);
const r = (m, p, b) => gh(m, `/repos/${REPO}${p}`, b);
const log = (event, detail) => console.log(JSON.stringify({at:new Date().toISOString(), event, ...detail}));
const ours = pr => pr.base.ref === BASE && pr.head.ref.startsWith(PREFIX) && pr.head.repo?.full_name === REPO;
const idOf = pr => pr.head.ref.slice(PREFIX.length);
const pulls = async state => (await r('GET', `/pulls?state=${state}&base=${BASE}&sort=updated&direction=desc&per_page=100`)).filter(ours);
const reviewsOf = pr => r('GET', `/pulls/${pr.number}/reviews?per_page=100`);
// The single mapped file a PR changes, as [kind, target, path], or undefined.
// Only what the consumer has a running consumer for (its mapped()).
async function mapped(pr) {
  const files = await r('GET', `/pulls/${pr.number}/files`);
  if (files.length !== 1 || files[0].status !== 'modified') return undefined;
  const setting = kind.mapped(files[0].filename);
  return setting && [...setting, files[0].filename];
}
// Never closed and one commit on its baseline; for a merged PR the same, plus the decision at merge.
async function eligible(pr) {
  const events = await r('GET', `/issues/${pr.number}/events?per_page=100`);
  if (events.length >= 100 || events.some(e => e.event === 'reopened' || (e.event === 'closed' && (!pr.merged_at || e.created_at < pr.merged_at)))) return false;
  const built = await r('GET', `/git/commits/${pr.head.sha}`);
  return built.parents.length === 1 && approved(pr, await reviewsOf(pr));
}
const valid = async (setting, value) => await kind.valid(setting[0], setting[1], value) === true;
async function close(pr, code) {
  await r('POST', `/issues/${pr.number}/comments`, {body:`Closed by the reconciler: ${code}.`});
  await r('PATCH', `/pulls/${pr.number}`, {state:'closed'});
  log('closed', {pr:pr.number, code});
}

for (const pr of await pulls('open')) {
  if (!approved(pr, await reviewsOf(pr))) { log('awaiting-approval', {pr:pr.number}); continue; }
  // A closed PR was reported as rejected; reopening it cannot revive the change.
  if (!await eligible(pr)) { await close(pr, 'CFG-REVIEW-REJECTED'); continue; }
  const setting = await mapped(pr);
  if (!setting) { await close(pr, 'CFG-UNMAPPED-FILES'); continue; }
  const proposed = await r('GET', `/contents/${setting[2]}?ref=${pr.head.sha}`);
  if (!await valid(setting, JSON.parse(Buffer.from(proposed.content, 'base64').toString('utf8')))) { await close(pr, setting[0] === 'policy-ref' ? 'CFG-REGISTRY-INVALID' : 'CFG-SCHEMA-INVALID'); continue; }
  const head = (await r('GET', `/git/ref/heads/${BASE}`)).object.sha;
  const commit = await r('GET', `/git/commits/${pr.head.sha}`);
  if (commit.parents.length !== 1 || commit.parents[0].sha !== head) { await close(pr, 'CFG-BASELINE-CHANGED'); continue; }
  const m = await r('PUT', `/pulls/${pr.number}/merge`, {sha:pr.head.sha, merge_method:'merge',
    commit_title:`Apply configuration change ${idOf(pr)}`});
  log('merged', {pr:pr.number, merge_commit:m.sha});
}

// Only the newest merge is deployed: an older one without a receipt is superseded, never re-applied.
const newest = (await pulls('closed')).filter(pr => pr.merged_at).sort((a, b) => b.merged_at.localeCompare(a.merged_at))[0];
if (newest && !await kind.receipts(idOf(newest))) {
  const pr = newest, id = idOf(pr);
  const target = await mapped(pr);
  const merge = await r('GET', `/git/commits/${pr.merge_commit_sha}`);
  const built = await r('GET', `/git/commits/${pr.head.sha}`);
  if (!await eligible(pr)) log('refused-ineligible-merge', {pr:pr.number});
  else if (!target) log('refused-unmapped-files', {pr:pr.number});
  else if (merge.parents[0]?.sha !== built.parents[0]?.sha) log('refused-baseline-changed', {pr:pr.number});
  else {
    const f = await r('GET', `/contents/${target[2]}?ref=${pr.merge_commit_sha}`);
    const value = JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'));
    if (!await valid(target, value)) {
      log('refused-invalid-value', {pr:pr.number});
      process.exit(1);
    }
    try {
      await kind.apply(target[0], target[1], value);
      const receipt = {change_id:id, revision:pr.merge_commit_sha,
        ...(target[0] === 'trust-zone' ? {framework:value.framework, uuid:value.uuid} : {})};
      kind.writeReceipt(receipt);
      log('applied', {pr:pr.number, ...receipt, value});
    } catch (e) { log('apply-failed', {pr:pr.number, error:e.message}); }
  }
}
