// M-CRM Meta Lead Ads webhook. No dependencies. Multi-tenant: page_id -> tenant.
const crypto = require('crypto');
const PROJECT = process.env.FIREBASE_PROJECT_ID || 'mans-crm-e7039';
const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN;
const APP_SECRET = process.env.META_APP_SECRET;
const GRAPH = 'https://graph.facebook.com/v19.0';

let sa = null;
function getSA() {
  if (!sa) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
    if (!raw) throw new Error('missing service account');
    sa = JSON.parse(raw.trim().startsWith('{') ? raw : Buffer.from(raw, 'base64').toString('utf8'));
  }
  return sa;
}
let tok = { v: null, exp: 0 };
async function accessToken() {
  if (tok.v && Date.now() < tok.exp - 60000) return tok.v;
  const s = getSA();
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const head = b64({ alg: 'RS256', typ: 'JWT' });
  const claim = b64({ iss: s.client_email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const sig = crypto.createSign('RSA-SHA256').update(head + '.' + claim).sign(s.private_key).toString('base64url');
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=' + head + '.' + claim + '.' + sig
  });
  const j = await r.json();
  if (!j.access_token) throw new Error('token error');
  tok = { v: j.access_token, exp: Date.now() + j.expires_in * 1000 };
  return tok.v;
}
const FS = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
async function fs(path, method, body) {
  const r = await fetch(FS + path, { method, headers: { authorization: 'Bearer ' + (await accessToken()), 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json();
  if (!r.ok) throw new Error('firestore ' + r.status);
  return j;
}
const str = (v) => ({ stringValue: String(v == null ? '' : v) });

async function tenantForPage(pageId) {
  const j = await fs(':runQuery', 'POST', { structuredQuery: { from: [{ collectionId: 'tenants' }], where: { fieldFilter: { field: { fieldPath: 'metaConnection.pageId' }, op: 'EQUAL', value: { stringValue: String(pageId) } } }, limit: 5 } });
  const hit = (j || []).find((x) => x.document);
  if (!hit) return null;
  const f = hit.document.fields || {};
  const mc = (f.metaConnection && f.metaConnection.mapValue && f.metaConnection.mapValue.fields) || {};
  const connected = mc.connected && mc.connected.booleanValue;
  return { id: hit.document.name.split('/').pop(), token: mc.pageAccessToken && mc.pageAccessToken.stringValue, connected };
}

function pick(fields, keys) {
  for (const f of fields) {
    const n = (f.name || '').toLowerCase();
    if (keys.some((k) => n.includes(k))) return (f.values || [])[0] || '';
  }
  return '';
}

async function handleLead(pageId, leadId, formId, createdTime) {
  const t = await tenantForPage(pageId);
  if (!t || !t.connected || !t.token) {
    await fs('/meta_unmapped_leads', 'POST', { fields: { pageId: str(pageId), leadId: str(leadId), at: { timestampValue: new Date().toISOString() } } });
    return 'unmapped';
  }
  const r = await fetch(`${GRAPH}/${leadId}?fields=field_data,created_time,ad_name,campaign_name,form_id&access_token=${encodeURIComponent(t.token)}`);
  const lead = await r.json();
  if (!r.ok || !lead.field_data) throw new Error('graph ' + r.status);
  const fd = lead.field_data;
  const first = pick(fd, ['first_name']);
  const last = pick(fd, ['last_name']);
  const name = pick(fd, ['full_name']) || [first, last].filter(Boolean).join(' ') || pick(fd, ['name']) || 'Meta Lead';
  const phone = pick(fd, ['phone']);
  const email = pick(fd, ['email']);
  const extra = fd.filter((f) => !/(name|phone|email)/i.test(f.name || '')).map((f) => `${f.name}: ${(f.values || []).join(', ')}`).join(' | ');
  const at = new Date().toISOString();
  await fs(`/tenants/${t.id}/clients?documentId=meta_${leadId}`, 'POST', {
    fields: {
      name: str(name), phone: str(phone), email: str(email), status: str('fresh'), source: str('Meta Ads'),
      assigned: str(''), budget: str(''), followup: str(''), nextdate: str(''),
      campaign: str(lead.campaign_name || ''), adName: str(lead.ad_name || ''), metaLeadId: str(leadId), metaFormId: str(formId || lead.form_id || ''),
      notes: { arrayValue: { values: extra ? [{ mapValue: { fields: { text: str(extra), by: str('Meta'), at: str(at) } } }] : [] } },
      createdAt: { timestampValue: createdTime ? new Date(createdTime * 1000).toISOString() : at }
    }
  }).catch((e) => { if (!/409/.test(String(e))) throw e; });
  return 'ok';
}

exports.handler = async (event) => {
  const q = event.queryStringParameters || {};
  if (event.httpMethod === 'GET') {
    if (VERIFY_TOKEN && q['hub.mode'] === 'subscribe' && q['hub.verify_token'] === VERIFY_TOKEN) return { statusCode: 200, body: q['hub.challenge'] || '' };
    return { statusCode: 403, body: 'forbidden' };
  }
  if (event.httpMethod !== 'POST') return { statusCode: 405, body: 'method' };
  const raw = event.isBase64Encoded ? Buffer.from(event.body || '', 'base64') : Buffer.from(event.body || '', 'utf8');
  const sig = (event.headers['x-hub-signature-256'] || '').replace('sha256=', '');
  if (!APP_SECRET) return { statusCode: 500, body: 'not configured' };
  const exp = crypto.createHmac('sha256', APP_SECRET).update(raw).digest('hex');
  const ok = sig.length === exp.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(exp));
  if (!ok) return { statusCode: 403, body: 'bad signature' };
  let body;
  try { body = JSON.parse(raw.toString('utf8')); } catch (e) { return { statusCode: 400, body: 'bad json' }; }
  const results = [];
  try {
    for (const entry of body.entry || []) {
      for (const ch of entry.changes || []) {
        if (ch.field !== 'leadgen' || !ch.value) continue;
        const v = ch.value;
        results.push(await handleLead(v.page_id || entry.id, v.leadgen_id, v.form_id, v.created_time));
      }
    }
  } catch (e) {
    console.error('lead error', e.message);
    return { statusCode: 500, body: 'error' };
  }
  return { statusCode: 200, body: JSON.stringify({ results }) };
};
