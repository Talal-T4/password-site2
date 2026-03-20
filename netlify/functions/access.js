const {
  HttpError,
  send,
  handleOptions,
  parseJsonBody,
  listCodes,
  buildStats,
  requireAdmin,
  getBearerToken,
  createCodeRecord,
  revokeCodeRecord,
  deleteCodeRecord,
  consumeAccessCode
} = require('./_shared');

exports.handler = async (event) => {
  const optionsResponse = handleOptions(event);
  if (optionsResponse) return optionsResponse;

  try {
    if (event.httpMethod === 'GET') {
      const token = getBearerToken(event.headers);
      let isAdmin = false;

      if (token) {
        requireAdmin(event);
        isAdmin = true;
      }

      const codes = await listCodes();
      const stats = buildStats(codes);

      if (isAdmin) {
        return send(200, { ok: true, codes, stats });
      }

      return send(200, { ok: true, stats });
    }

    if (event.httpMethod !== 'POST') {
      return send(405, { ok: false, error: 'Method not allowed.' });
    }

    const body = parseJsonBody(event);
    const action = String(body.action || '').trim();

    if (action === 'verify_code') {
      const code = String(body.code || '').trim().toUpperCase();
      if (!code) {
        return send(400, { ok: false, error: 'Access password is required.' });
      }

      const match = await consumeAccessCode(code);
      if (!match) {
        return send(401, { ok: false, error: 'Password not found or no longer active.' });
      }

      return send(200, {
        ok: true,
        code: match,
        message: match.oneTime
          ? 'One-time password accepted and disabled after use.'
          : 'Password accepted. Welcome.'
      });
    }

    requireAdmin(event);

    if (action === 'generate') {
      const code = await createCodeRecord({
        label: body.label,
        prefix: body.prefix,
        length: body.length,
        note: body.note,
        oneTime: body.oneTime
      });
      return send(200, {
        ok: true,
        code,
        message: 'New access password generated and saved online.'
      });
    }

    if (action === 'revoke') {
      const codeId = String(body.codeId || '').trim();
      if (!codeId) {
        return send(400, { ok: false, error: 'Password id is required.' });
      }
      const code = await revokeCodeRecord(codeId);
      return send(200, {
        ok: true,
        code,
        message: 'Password revoked.'
      });
    }

    if (action === 'delete') {
      const codeId = String(body.codeId || '').trim();
      if (!codeId) {
        return send(400, { ok: false, error: 'Password id is required.' });
      }
      await deleteCodeRecord(codeId);
      return send(200, {
        ok: true,
        message: 'Revoked password deleted.'
      });
    }

    return send(400, { ok: false, error: 'Unknown access action.' });
  } catch (error) {
    if (error instanceof HttpError) {
      return send(error.statusCode, { ok: false, error: error.message });
    }
    return send(500, { ok: false, error: error.message || 'Unknown server error.' });
  }
};
