import { readFileSync } from 'fs';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const require = createRequire(import.meta.url);
const HERE = dirname(fileURLToPath(import.meta.url));
const SNIP = join(HERE, '..', 'tools', 'snippets');

function load(name) {
  return readFileSync(join(SNIP, name), 'utf8');
}
function run(js, { input, nodes }) {
  const $input = { first: () => ({ json: input }), all: () => input._all || [{ json: input }] };
  const $ = (name) => ({ first: () => ({ json: nodes[name] }) });
  const fn = new Function('$input', '$', 'require', js + '\n');
  return fn($input, $, require);
}
let failed = 0;
function check(name, cond, extra='') {
  if (!cond) { failed++; console.log('FAIL', name, extra); }
  else console.log('ok', name);
}
const cfgAuth = { expectedToken: 'demo-token' };
let r = run(load('check_auth.js'), { input: { headers: { 'x-webhook-token': 'demo-token' }, body: { event: 'x' } }, nodes: { Config: cfgAuth } })[0].json;
check('auth ok', r.authorized === true && r.reason === 'ok');
r = run(load('check_auth.js'), { input: { headers: {}, body: {} }, nodes: { Config: cfgAuth } })[0].json;
check('auth missing', r.authorized === false && r.reason === 'missing_token');
r = run(load('check_auth.js'), { input: { headers: { 'x-webhook-token': 'wrong' }, body: {} }, nodes: { Config: cfgAuth } })[0].json;
check('auth bad', r.authorized === false && r.reason === 'bad_token');
r = run(load('check_auth.js'), { input: { headers: { authorization: 'Bearer demo-token' }, body: {} }, nodes: { Config: cfgAuth } })[0].json;
check('auth bearer', r.authorized === true);
r = run(load('check_schema.js'), { input: { authorized: true, body: { event: 'x' } }, nodes: { Config: { requiredFields: 'event' } } })[0].json;
check('schema ok', r.valid === true && r.http_code === 200);
r = run(load('check_schema.js'), { input: { authorized: true, body: {} }, nodes: { Config: { requiredFields: 'event' } } })[0].json;
check('schema 422', r.valid === false && r.http_code === 422 && r.missing[0]==='event');
r = run(load('normalize.js'), { input: { headers: { 'X-Webhook-Token': 'demo-token' }, body: { event: 'x' }, source: 'manual' }, nodes: {} })[0].json;
check('normalize lowercases headers', r.headers['x-webhook-token'] === 'demo-token' && r.source === 'manual');
if (failed) { console.log(failed, 'failed'); process.exit(1); }
console.log('all js tests passed');
