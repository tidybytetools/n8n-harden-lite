const cfg = $('Config').first().json;
const item = $input.first().json;
const required = String(cfg.requiredFields || 'event')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const body = item.body && typeof item.body === 'object' && !Array.isArray(item.body)
  ? item.body
  : {};
const missing = required.filter((k) => body[k] === undefined || body[k] === null || body[k] === '');
const valid = missing.length === 0;
const http_code = item.authorized === false ? 401 : (valid ? 200 : 422);
return [{ json: Object.assign({}, item, { valid: valid, missing: missing, http_code: http_code }) }];
