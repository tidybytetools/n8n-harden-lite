const cfg = $('Config').first().json;
const item = $input.first().json;
const expected = String(cfg.expectedToken || '');
const hdr = item.headers || {};
let got = hdr['x-webhook-token'] || hdr['x-api-key'] || '';
const authorization = hdr['authorization'] || '';
if (!got && String(authorization).toLowerCase().startsWith('bearer ')) {
  got = authorization.slice(7).trim();
}
let reason = 'ok';
let authorized = true;
if (!expected) {
  authorized = false;
  reason = 'server_misconfigured';
} else if (!got) {
  authorized = false;
  reason = 'missing_token';
} else if (got !== expected) {
  authorized = false;
  reason = 'bad_token';
}
return [{ json: Object.assign({}, item, { authorized: authorized, reason: reason }) }];
