// The live journey in the operator's browser for zone.sh: reset, run, revoke, run again, reset, with an
// observer watching. Passwords are read from PERSONAS and never printed. What the page and the session
// show is written to OUT; zone.sh judges it.
// Environment: PLAYWRIGHT_MODULE, ORIGIN, OUT, PERSONAS.
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
const {chromium} = createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE);
const {ORIGIN, OUT} = process.env;
const secrets = Object.fromEntries(fs.readFileSync(process.env.PERSONAS, 'utf8').trim().split('\n').map(l => l.split(/=(.*)/s).slice(0, 2)));
const log = line => console.log(new Date().toISOString() + '  ' + line);
const save = (name, value) => fs.writeFileSync(path.join(OUT, name), JSON.stringify(value, null, 1));

const browser = await chromium.launch({args: ['--host-resolver-rules=MAP ui.zt74.test 127.0.0.1, MAP id.zt74.test 127.0.0.1']});
async function login(role) {
  // The front's certificate is from the run's local CA, which this throwaway browser profile does not hold.
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 2400}});
  const page = await context.newPage();
  await page.goto(ORIGIN + '/dev/facis-demo/');
  await page.locator('header .login-button', {hasText: 'Log in'}).click();
  await page.waitForURL(/id\.zt74\.test/);
  await page.fill('#username', 'demo-' + role);
  await page.fill('#password', secrets['DEMO_' + role.toUpperCase() + '_PASSWORD']);
  await page.click('#kc-login');
  await page.waitForURL(ORIGIN + '/dev/facis-demo/**');
  await page.locator('.identity-label').waitFor({timeout: 30000});
  await page.getByRole('button', {name: 'Journey', exact: true}).click();
  log(role + ' logged in');
  return page;
}
const session = page => page.evaluate(async () => (await fetch('/dev/ztd/api/session', {cache: 'no-store'})).json());
const shown = page => page.$$eval('ol.live-run li', lis => lis.map(li => li.innerText.replace(/\s+/g, ' ').trim()));

const operator = await login('operator');
const observer = await login('observer');
// One hook from its button to the answer of its request.
async function hook(name, button) {
  await operator.getByRole('button', {name: button, exact: true}).click();
  const answer = operator.waitForResponse(r => r.url().endsWith('/ztd/scenario/' + name), {timeout: 480000});
  await operator.getByRole('button', {name: /^Confirm /}).click();
  const response = await answer;
  const body = await response.json();
  log(name + ': HTTP ' + response.status() + ' ' + (body.error?.code || body.outcome || 'ok'));
  return {status: response.status(), body};
}
async function run(file) {
  const answer = await hook('run', 'Run live journey');
  await operator.waitForTimeout(3000);
  save(file + '.json', {answer, run: (await session(operator)).scenarioRun, operator: await shown(operator)});
  await operator.screenshot({path: path.join(OUT, file + '.png'), fullPage: true});
}
save('reset.json', await hook('reset', 'Reset scenario'));
await run('run');
await observer.reload();
await observer.getByRole('button', {name: 'Journey', exact: true}).click();
await observer.locator('ol.live-run li').first().waitFor({timeout: 30000});
const button = observer.getByRole('button', {name: 'Run live journey', exact: true});
save('observer.json', {steps: await shown(observer), runButton: await button.count() ? (await button.isDisabled() ? 'disabled' : 'enabled') : 'absent',
  // Asked directly as well: a hidden or disabled button is not the control.
  direct: await observer.evaluate(async () => {
    const s = await (await fetch('/dev/ztd/api/session', {cache: 'no-store'})).json();
    const r = await fetch('/dev/ztd/scenario/run', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-FACIS-CSRF': s.csrf}, body: '{}'});
    return [r.status, (await r.json()).error?.code];
  })});
await observer.screenshot({path: path.join(OUT, 'observer.png'), fullPage: true});
// A phone's width: every step stays inside the page, with no sideways scroll.
await observer.setViewportSize({width: 390, height: 2400});
await observer.waitForTimeout(500);
save('narrow.json', await observer.evaluate(() => ({width: innerWidth, count: [...document.querySelectorAll('ol.live-run li')].filter(e => e.checkVisibility({visibilityProperty: true}) && e.getBoundingClientRect().height > 0).length, page: document.documentElement.scrollWidth,
  steps: [...document.querySelectorAll('ol.live-run li, ol.live-run li *')].reduce((right, e) => Math.max(right, Math.ceil(e.getBoundingClientRect().right)), 0)})));
await observer.screenshot({path: path.join(OUT, 'narrow.png'), fullPage: true});
save('revoke.json', await hook('revoke', 'Prepare live revocation'));
await run('run-revoked');
save('reset-after.json', await hook('reset', 'Reset scenario'));
await browser.close();
