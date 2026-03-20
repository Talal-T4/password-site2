const {
  HttpError,
  send,
  handleOptions,
  parseJsonBody,
  sha256,
  createAdminToken,
  verifyAdminToken,
  getAdminHash,
  setAdminHash,
  requireAdmin,
  getBearerToken
} = require('./_shared');

exports.handler = async (event) => {
  const optionsResponse = handleOptions(event);
  if (optionsResponse) return optionsResponse;

  try {
    if (event.httpMethod === 'GET') {
      try {
        requireAdmin(event);
        return send(200, { ok: true, valid: true });
      } catch (error) {
        return send(200, { ok: true, valid: false });
      }
    }

    if (event.httpMethod !== 'POST') {
      return send(405, { ok: false, error: 'Method not allowed.' });
    }

    const body = parseJsonBody(event);
    const action = String(body.action || '').trim();

    if (action === 'login') {
      const password = String(body.password || '');
      if (!password) {
        return send(400, { ok: false, error: 'Admin password is required.' });
      }

      const storedHash = await getAdminHash();
      const passwordHash = sha256(password);
      if (passwordHash !== storedHash) {
        return send(401, { ok: false, error: 'Admin password is not correct.' });
      }

      const session = createAdminToken();
      return send(200, {
        ok: true,
        token: session.token,
        expiresAt: session.expiresAt
      });
    }

    if (action === 'validate') {
      verifyAdminToken(getBearerToken(event.headers));
      return send(200, { ok: true, valid: true });
    }

    if (action === 'change_password') {
      requireAdmin(event);

      const currentPassword = String(body.currentPassword || '');
      const newPassword = String(body.newPassword || '');
      if (!currentPassword || !newPassword) {
        return send(400, { ok: false, error: 'Current and new passwords are required.' });
      }
      if (newPassword.length < 8) {
        return send(400, { ok: false, error: 'Use at least 8 characters for the new admin password.' });
      }

      const storedHash = await getAdminHash();
      const currentHash = sha256(currentPassword);
      if (currentHash !== storedHash) {
        return send(401, { ok: false, error: 'Current admin password is incorrect.' });
      }

      const newHash = sha256(newPassword);
      await setAdminHash(newHash);

      const session = createAdminToken();
      return send(200, {
        ok: true,
        message: 'Admin password updated successfully.',
        token: session.token,
        expiresAt: session.expiresAt
      });
    }

    return send(400, { ok: false, error: 'Unknown auth action.' });
  } catch (error) {
    if (error instanceof HttpError) {
      return send(error.statusCode, { ok: false, error: error.message });
    }
    return send(500, { ok: false, error: error.message || 'Unknown server error.' });
  }
};
