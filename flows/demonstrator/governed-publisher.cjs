'use strict';
// Server-only IF-06 publisher adapter (docs/governed-config.md, "Adapter required from the
// publishing team"). Its only write is a pull request on the team fork's config branch. It never
// merges, deploys or publishes: a separate reconciler (scripts/governed-config/reconcile.mjs)
// merges an approved PR and applies it, and writes the receipt this adapter reads.
const REPO = 'Fune5tiAtlas/facis-zero-trust-demonstrator';   // ponytail: one allow-listed fork
const PREFIX = 'config/zt45/';                                 // one head branch per change_id
const FILES = {'trust-zone':() => 'demonstrator/config/trust-zone.json',
  'policy-ref':target => `demonstrator/config/policy-${target}.json`};
const sha = v => typeof v === 'string' && /^[0-9a-f]{40}$/.test(v);

// request(method, path, body) -> parsed JSON; throws an Error with .status on HTTP failure.
function githubRequest(token, api = 'https://api.github.com') {
  return async (method, path, body) => {
    const res = await fetch(api + path, {method, signal:AbortSignal.timeout(8000), headers:{
      authorization:`Bearer ${token}`, accept:'application/vnd.github+json',
      'x-github-api-version':'2022-11-28', ...(body ? {'content-type':'application/json'} : {})},
      body:body ? JSON.stringify(body) : undefined});
    if (!res.ok) throw Object.assign(Error(`github ${res.status}`), {status:res.status});
    return res.status === 204 ? null : res.json();
  };
}

// An approval counts only from someone other than the PR author, on the merged head commit.
function approved(pr, reviews) {
  return reviews.some(r => r.state === 'APPROVED' && r.commit_id === pr.head.sha &&
    r.user?.login && r.user.login !== pr.user.login);
}

function createGovernedPublisher({request, repo = REPO, base, registry, observe, receipts, journal}) {
  if (repo !== REPO || typeof base !== 'string' || !base.startsWith('config/') ||
      [request, registry, observe, receipts].some(f => typeof f !== 'function')) throw Error('CFG-PUBLISHER-CONFIG');
  const owner = repo.split('/')[0];
  const r = (method, path, body) => request(method, `/repos/${repo}${path}`, body);
  const path = change => FILES[change.kind]?.(change.target) ?? (() => { throw Error('CFG-UNSUPPORTED-KIND'); })();
  const head = async branch => (await r('GET', `/git/ref/heads/${branch}`)).object.sha;
  async function file(change, ref) {
    const f = await r('GET', `/contents/${path(change)}?ref=${ref}`);
    return {blob:f.sha, value:JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'))};
  }
  async function pull(id) {
    const list = await r('GET', `/pulls?state=all&head=${owner}:${PREFIX}${id}&base=${base}`);
    if (list.length > 1) throw Error('CFG-DUPLICATE-PR');   // must never happen; refuse to guess
    return list[0];
  }
  // The file holds the declared configuration; the TRAIN entry identity stays with the selection.
  function declared(change, value) {
    if (change.kind === 'trust-zone') return {baseline:{kind:'trust-zone', target:value.zone, payload:{zone:value.zone}},
      framework:value.framework, uuid:value.uuid};
    return {baseline:{kind:'policy-ref', target:change.target, payload:{bundle:value.bundle, revision:value.revision}}};
  }
  return {
    journal,
    async validate(change) {
      const baseRevision = await head(base);
      const {baseline, ...identity} = declared(change, (await file(change, baseRevision)).value);
      const out = {json_schema:true, shacl:true, baseline, baseRevision, ...identity};   // no shapes for these kinds
      if (change.kind === 'policy-ref') out.registry = await registry(change.payload.bundle, change.payload.revision) === true;
      return out;
    },
    // Exactly one PR per change_id: the head branch is named by it, so a retry after a lost
    // acknowledgement finds the same branch and PR instead of opening another.
    async submit(change, context) {
      const id = change.change_id, branch = PREFIX + id;
      const existing = await pull(id);
      if (existing) return {change_id:id, pr_url:existing.html_url};
      if (!sha(context.baseRevision)) throw Error('CFG-BASELINE-INVALID');
      let at;
      try { at = await head(branch); } catch (e) {
        if (e.status !== 404) throw e;
        await r('POST', '/git/refs', {ref:`refs/heads/${branch}`, sha:context.baseRevision});
        at = context.baseRevision;
      }
      if (at === context.baseRevision) {
        const {blob, value} = await file(change, context.baseRevision);
        if (JSON.stringify(declared(change, value).baseline) !== JSON.stringify(context.baseline)) throw Error('CFG-BASELINE-CHANGED');
        const next = change.kind === 'trust-zone' ?
          {zone:change.payload.zone, framework:context.framework, uuid:context.uuid} : change.payload;
        await r('PUT', `/contents/${path(change)}`, {branch, sha:blob,
          message:`Set ${change.kind} ${change.target} for change ${id}`,
          content:Buffer.from(JSON.stringify(next, null, 2) + '\n').toString('base64')});
      } else {
        // Our own earlier, interrupted attempt: one commit on the expected baseline.
        const c = await r('GET', `/git/commits/${at}`);
        if (c.parents.length !== 1 || c.parents[0].sha !== context.baseRevision || !c.message.includes(id)) throw Error('CFG-BRANCH-FOREIGN');
      }
      try {
        const pr = await r('POST', '/pulls', {head:branch, base, title:`Configuration change ${id}`,
          body:`IF-06 change_id: ${id}\nkind: ${change.kind}\ntarget: ${change.target}` +
            (context.reverts ? `\nreverts: ${context.reverts}` : '') + '\n\nMerged only by the reconciler after an approval by another reviewer.'});
        return {change_id:id, pr_url:pr.html_url};
      } catch (e) {
        const again = e.status === 422 && await pull(id);
        if (again) return {change_id:id, pr_url:again.html_url};
        throw e;
      }
    },
    // Reads only. An open PR is review; merged needs the reconciler's receipt for that merge
    // commit before it is published. No PR yet is unknown, never rejected.
    async status(id) {
      const pr = await pull(id);
      if (!pr) throw Error('CFG-SUBMISSION-UNKNOWN');
      const out = {change_id:id, pr_url:pr.html_url};
      if (pr.state === 'open') return {...out, status:'review'};
      if (!pr.merged_at) return {...out, status:'rejected'};
      if (!approved(pr, await r('GET', `/pulls/${pr.number}/reviews`))) throw Error('CFG-MERGED-WITHOUT-APPROVAL');
      const receipt = await receipts(id);
      if (!receipt || receipt.change_id !== id || receipt.revision !== pr.merge_commit_sha) return {...out, status:'merged'};
      return {...out, status:'published', receipt};
    },
    // The running system's answer, never the request: observe() asks the consumer itself.
    async readBack(change) {
      const seen = await observe(change.kind, change.target);
      const target = change.kind === 'trust-zone' ? seen.payload.zone : change.target;
      return {effective:{kind:change.kind, target, payload:seen.payload},
        ...(seen.framework !== undefined ? {framework:seen.framework, uuid:seen.uuid} : {})};
    }
  };
}

module.exports = {createGovernedPublisher, githubRequest, approved, REPO, PREFIX, FILES};
