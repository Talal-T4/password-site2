const crypto = require('crypto');

const JSON_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Generator-Key',
  'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS'
};

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

function send(statusCode, payload, extraHeaders = {}) {
  return {
    statusCode,
    headers: { ...JSON_HEADERS, ...extraHeaders },
    body: JSON.stringify(payload)
  };
}

function handleOptions(event) {
  if (event.httpMethod !== 'OPTIONS') return null;
  return {
    statusCode: 204,
    headers: JSON_HEADERS,
    body: ''
  };
}

function normalizeHeader(headers, key) {
  if (!headers) return '';
  const wanted = String(key).toLowerCase();
  for (const [headerKey, headerValue] of Object.entries(headers)) {
    if (String(headerKey).toLowerCase() === wanted) {
      return Array.isArray(headerValue) ? String(headerValue[0] || '') : String(headerValue || '');
    }
  }
  return '';
}

function getBearerToken(headers) {
  const authorization = normalizeHeader(headers, 'authorization');
  if (!authorization) return '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function parseJsonBody(event) {
  if (!event.body) return {};
  try {
    return JSON.parse(event.body);
  } catch (error) {
    throw new HttpError(400, 'Invalid JSON body.');
  }
}

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

function getSessionSecret() {
  return process.env.SESSION_SECRET || process.env.GENERATOR_KEY || 'change-this-session-secret';
}

function encodeBase64Url(value) {
  const source = typeof value === 'string' ? value : JSON.stringify(value);
  return Buffer.from(source).toString('base64url');
}

function decodeBase64Url(value) {
  return Buffer.from(String(value), 'base64url').toString('utf8');
}

function signToken(unsignedToken) {
  return crypto
    .createHmac('sha256', getSessionSecret())
    .update(unsignedToken)
    .digest('base64url');
}

function createAdminToken() {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    role: 'admin',
    iat: now,
    exp: now + (60 * 60 * 12)
  };
  const header = encodeBase64Url({ alg: 'HS256', typ: 'JWT' });
  const body = encodeBase64Url(payload);
  const unsignedToken = `${header}.${body}`;
  const signature = signToken(unsignedToken);
  return {
    token: `${unsignedToken}.${signature}`,
    expiresAt: new Date(payload.exp * 1000).toISOString()
  };
}

function verifyAdminToken(token) {
  if (!token) {
    throw new HttpError(401, 'Missing admin token.');
  }

  const parts = String(token).split('.');
  if (parts.length !== 3) {
    throw new HttpError(401, 'Invalid admin token.');
  }

  const [headerPart, payloadPart, signature] = parts;
  const unsignedToken = `${headerPart}.${payloadPart}`;
  const expectedSignature = signToken(unsignedToken);
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expectedSignature);

  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
    throw new HttpError(401, 'Invalid admin token signature.');
  }

  let payload;
  try {
    payload = JSON.parse(decodeBase64Url(payloadPart));
  } catch (error) {
    throw new HttpError(401, 'Invalid admin token payload.');
  }

  const now = Math.floor(Date.now() / 1000);
  if (!payload || payload.role !== 'admin' || !payload.exp || payload.exp < now) {
    throw new HttpError(401, 'Admin session expired. Please log in again.');
  }

  return payload;
}

function getSupabaseConfig() {
  const url = String(process.env.SUPABASE_URL || '').replace(/\/$/, '');
  const serviceKey = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '');
  if (!url || !serviceKey) {
    throw new HttpError(500, 'Missing Supabase configuration. Add SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in Netlify environment variables.');
  }
  return { url, serviceKey };
}

function parseSupabaseResponseText(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch (error) {
    return { raw: text };
  }
}

async function supabaseRequest(path, options = {}) {
  const { url, serviceKey } = getSupabaseConfig();
  const {
    method = 'GET',
    body,
    headers = {},
    prefer
  } = options;

  const response = await fetch(`${url}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: serviceKey,
      Authorization: `Bearer ${serviceKey}`,
      'Content-Type': 'application/json',
      ...(prefer ? { Prefer: prefer } : {}),
      ...headers
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });

  const text = await response.text();
  const data = parseSupabaseResponseText(text);

  if (!response.ok) {
    const message =
      (data && typeof data === 'object' && (data.message || data.error_description || data.hint || data.details || data.raw)) ||
      `Supabase request failed with status ${response.status}.`;
    throw new HttpError(response.status, String(message));
  }

  return data;
}

async function supabaseRpc(functionName, args = {}) {
  const { url, serviceKey } = getSupabaseConfig();
  const response = await fetch(`${url}/rest/v1/rpc/${functionName}`, {
    method: 'POST',
    headers: {
      apikey: serviceKey,
      Authorization: `Bearer ${serviceKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(args)
  });

  const text = await response.text();
  const data = parseSupabaseResponseText(text);

  if (!response.ok) {
    const message =
      (data && typeof data === 'object' && (data.message || data.error_description || data.hint || data.details || data.raw)) ||
      `Supabase RPC failed with status ${response.status}.`;
    throw new HttpError(response.status, String(message));
  }

  return data;
}

async function getAdminHash() {
  const query = new URLSearchParams({
    select: 'setting_value',
    setting_key: 'eq.admin_password_hash',
    limit: '1'
  });
  const rows = await supabaseRequest(`app_settings?${query.toString()}`);
  if (!Array.isArray(rows) || !rows.length || !rows[0].setting_value) {
    throw new HttpError(500, 'Admin password hash is missing. Run the supplied Supabase SQL setup script first.');
  }
  return String(rows[0].setting_value);
}

async function setAdminHash(hash) {
  const query = new URLSearchParams({ setting_key: 'eq.admin_password_hash' });
  const rows = await supabaseRequest(`app_settings?${query.toString()}`, {
    method: 'PATCH',
    body: {
      setting_value: String(hash),
      updated_at: new Date().toISOString()
    },
    prefer: 'return=representation'
  });

  if (!Array.isArray(rows) || !rows.length) {
    throw new HttpError(500, 'Admin password settings row is missing. Run the supplied Supabase SQL setup script first.');
  }

  return rows[0];
}

function serializeCode(row) {
  return {
    id: row.id,
    code: row.code,
    label: row.label,
    note: row.note || '',
    oneTime: Boolean(row.one_time),
    active: Boolean(row.active),
    usageCount: Number(row.usage_count || 0),
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at || null
  };
}

async function listCodes() {
  const query = new URLSearchParams({
    select: 'id,code,label,note,one_time,active,usage_count,created_at,last_used_at',
    order: 'created_at.desc'
  });
  const rows = await supabaseRequest(`access_codes?${query.toString()}`);
  return Array.isArray(rows) ? rows.map(serializeCode) : [];
}

function buildStats(codes) {
  const totalCodes = codes.length;
  const usedCodes = codes.filter(code => (code.usageCount || 0) > 0).length;
  const activeCodes = codes.filter(code => code.active).length;
  const oneTimeCodes = codes.filter(code => code.oneTime).length;
  return {
    totalCodes,
    usedCodes,
    activeCodes,
    oneTimeCodes
  };
}

function requireAdmin(event) {
  const token = getBearerToken(event.headers);
  return verifyAdminToken(token);
}

function generateAccessCode(prefix, length) {
  const safePrefix = String(prefix || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 8);

  const safeLength = Math.max(8, Math.min(16, Number(length) || 12));
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(safeLength);
  const raw = Array.from(bytes, byte => alphabet[byte % alphabet.length]).join('');
  const grouped = raw.match(/.{1,4}/g).join('-');
  return safePrefix ? `${safePrefix}-${grouped}` : grouped;
}

async function createCodeRecord({ label, prefix, length, note, oneTime }) {
  const baseRecord = {
    label: String(label || 'Untitled access password').trim() || 'Untitled access password',
    note: String(note || '').trim(),
    one_time: Boolean(oneTime),
    active: true,
    usage_count: 0
  };

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const record = {
      ...baseRecord,
      code: generateAccessCode(prefix, length)
    };

    try {
      const created = await supabaseRequest('access_codes', {
        method: 'POST',
        body: record,
        prefer: 'return=representation'
      });

      const row = Array.isArray(created) ? created[0] : created;
      return serializeCode(row);
    } catch (error) {
      const message = String(error && error.message ? error.message : '');
      const looksLikeDuplicate = error instanceof HttpError && error.statusCode === 409;
      if (!looksLikeDuplicate && !/duplicate|unique/i.test(message)) {
        throw error;
      }
    }
  }

  throw new HttpError(500, 'Could not generate a unique password. Please try again.');
}

async function revokeCodeRecord(codeId) {
  const query = new URLSearchParams({ id: `eq.${String(codeId)}` });
  const rows = await supabaseRequest(`access_codes?${query.toString()}`, {
    method: 'PATCH',
    body: { active: false },
    prefer: 'return=representation'
  });
  if (!Array.isArray(rows) || !rows.length) {
    throw new HttpError(404, 'Password not found.');
  }
  return serializeCode(rows[0]);
}

async function deleteCodeRecord(codeId) {
  const query = new URLSearchParams({ id: `eq.${String(codeId)}` });
  await supabaseRequest(`access_codes?${query.toString()}`, {
    method: 'DELETE',
    prefer: 'return=minimal'
  });
}

async function consumeAccessCode(inputCode) {
  const result = await supabaseRpc('consume_access_code', { input_code: String(inputCode || '').trim() });
  if (!Array.isArray(result) || !result.length) {
    return null;
  }
  return serializeCode(result[0]);
}

module.exports = {
  JSON_HEADERS,
  HttpError,
  send,
  handleOptions,
  normalizeHeader,
  getBearerToken,
  parseJsonBody,
  sha256,
  createAdminToken,
  verifyAdminToken,
  getSupabaseConfig,
  supabaseRequest,
  supabaseRpc,
  getAdminHash,
  setAdminHash,
  listCodes,
  buildStats,
  requireAdmin,
  generateAccessCode,
  createCodeRecord,
  revokeCodeRecord,
  deleteCodeRecord,
  consumeAccessCode,
  serializeCode
};
