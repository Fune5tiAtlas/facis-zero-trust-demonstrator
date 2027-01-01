'use strict';
// One IF-06 command through the governed workflow (flows/demonstrator/governed-config.js) bound to
// the real publisher adapter, the UI's own validator and the durable journal, as ORCE binds it.
// Each run is a fresh process: pending state comes back from the journal, as after a restart.
//   GITHUB_TOKEN=... KUBECONFIG=... JOURNAL=/abs/governed.json \
//     node scripts/governed-config/command.cjs <operator|observer> <config-submit|config-status|config-revert> '<json>'
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {createGovernedPublisher, githubRequest} = require('../../flows/demonstrator/governed-publisher.cjs');
const journalFor = require('../../flows/demonstrator/governed-journal.cjs');
const kind = require('./kind.cjs');

const source = fs.readFileSync(path.join(__dirname, '../../flows/demonstrator/identity-on-start.js'), 'utf8');
const validate = new Function('nodeUrl', 'crypto', 'https', 'node', 'context', 'global', 'Buffer',
  source + '\nreturn validateConfigChange;')(require('node:url'), crypto, {}, {status() {}}, {}, {set() {}}, Buffer);
const sessions = {operator:{role:'ztd-operator', claims:{preferred_username:'zt45-operator'}},
  observer:{role:'ztd-observer', claims:{preferred_username:'zt45-observer'}}};

(async () => {
  const [who, type, data] = process.argv.slice(2);
  const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
  const provider = createGovernedPublisher({request:githubRequest(process.env.GITHUB_TOKEN),
    base:process.env.CONFIG_BASE || 'config/zt45-local', registry:kind.registry, observe:kind.observe, receipts:kind.receipts,
    journal:journalFor(process.env.JOURNAL), kinds:kind.consumers,
    excludedReviewers:(process.env.EXCLUDED_REVIEWERS || '').split(',').filter(Boolean)});   // only kinds with a running consumer here
  // ponytail: the scenario lock is the journal's active record; one process at a time.
  const flow = createGovernedConfig({provider, validate, randomUUID:() => crypto.randomUUID(),
    beginPublication:() => () => {}});
  if (!flow.enabled) { console.log(JSON.stringify({status:503, code:'CFG-PROVIDER-UNAVAILABLE'})); process.exit(1); }
  const out = await flow.command(type, JSON.parse(data), sessions[who]);
  console.log(JSON.stringify({at:new Date().toISOString(), who, type, request:JSON.parse(data), ...out}));
})();
