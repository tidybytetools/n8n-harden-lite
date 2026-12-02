const item = $input.first().json;
const headersIn = item.headers || {};
const headers = {};
for (const k of Object.keys(headersIn)) {
  headers[String(k).toLowerCase()] = headersIn[k];
}
let body = item.body;
if (body === undefined) {
  const copy = Object.assign({}, item);
  delete copy.headers;
  delete copy.query;
  delete copy.params;
  delete copy.webhookUrl;
  delete copy.executionMode;
  delete copy.source;
  delete copy.rawBody;
  body = copy;
}
const rawBody = (typeof item.rawBody === 'string' && item.rawBody !== '')
  ? item.rawBody
  : (typeof body === 'string' ? body : JSON.stringify(body || {}));
const source = item.source ? String(item.source) : (item.webhookUrl ? 'webhook' : 'manual');
return [{ json: { source: source, headers: headers, body: body, rawBody: rawBody } }];
