const { JSON_HEADERS, send, handleOptions, normalizeHeader, HttpError } = require('./_shared');

function safeLine(value) {
  return String(value ?? '')
    .replace(/[`]/g, '\\`')
    .replace(/[\r\n]+/g, ' ')
    .trim();
}

function buildDiscordMessage(payload) {
  const createdAt = payload.createdAt ? new Date(payload.createdAt) : new Date();
  const createdLabel = Number.isNaN(createdAt.getTime()) ? new Date().toLocaleString() : createdAt.toLocaleString();
  const lines = [
    payload.type === 'test' ? '🧪 Bridge test received' : '🔐 New password generated',
    `Label: ${safeLine(payload.label || 'Untitled access password')}`,
    `Code: \`${safeLine(payload.code || 'N/A')}\``,
    `One-time: ${payload.oneTime ? 'Yes' : 'No'}`,
    `Created: ${createdLabel}`
  ];

  if (payload.note) {
    lines.push(`Note: ${safeLine(payload.note)}`);
  }

  if (typeof payload.usageCount === 'number') {
    lines.push(`Usage count: ${payload.usageCount}`);
  }

  const content = lines.join('\n');
  return content.length > 1900 ? `${content.slice(0, 1890)}…` : content;
}

async function postToDiscordWebhook(webhookUrl, content) {
  const url = webhookUrl.includes('?') ? `${webhookUrl}&wait=true` : `${webhookUrl}?wait=true`;
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      content,
      allowed_mentions: { parse: [] }
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new HttpError(response.status, `Discord webhook returned ${response.status}: ${text}`);
  }

  const text = await response.text();
  return text ? JSON.parse(text) : {};
}

async function postToDiscordBot(botToken, channelId, content) {
  const response = await fetch(`https://discord.com/api/v10/channels/${channelId}/messages`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bot ${botToken}`
    },
    body: JSON.stringify({
      content,
      allowed_mentions: { parse: [] }
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new HttpError(response.status, `Discord API returned ${response.status}: ${text}`);
  }

  return response.json();
}

async function postToDiscord(content) {
  const webhookUrl = String(process.env.DISCORD_WEBHOOK_URL || '');
  const botToken = String(process.env.DISCORD_BOT_TOKEN || '');
  const channelId = String(process.env.DISCORD_CHANNEL_ID || '');

  if (webhookUrl) {
    const message = await postToDiscordWebhook(webhookUrl, content);
    return {
      mode: 'webhook',
      messageId: message.id || null
    };
  }

  if (botToken && channelId) {
    const message = await postToDiscordBot(botToken, channelId, content);
    return {
      mode: 'bot',
      messageId: message.id || null
    };
  }

  throw new HttpError(500, 'Missing Discord configuration. Add DISCORD_WEBHOOK_URL or both DISCORD_BOT_TOKEN and DISCORD_CHANNEL_ID in Netlify environment variables.');
}

exports.handler = async (event) => {
  const optionsResponse = handleOptions(event);
  if (optionsResponse) return optionsResponse;

  if (event.httpMethod === 'GET') {
    return send(200, {
      ok: true,
      message: 'Password bridge is live.',
      mode: process.env.DISCORD_WEBHOOK_URL ? 'webhook' : ((process.env.DISCORD_BOT_TOKEN && process.env.DISCORD_CHANNEL_ID) ? 'bot' : 'unconfigured')
    });
  }

  if (event.httpMethod !== 'POST') {
    return send(405, { ok: false, error: 'Method not allowed.' });
  }

  try {
    const generatorKey = String(process.env.GENERATOR_KEY || '');
    const providedKey = normalizeHeader(event.headers, 'x-generator-key');
    if (generatorKey && providedKey !== generatorKey) {
      return send(401, { ok: false, error: 'Invalid X-Generator-Key.' });
    }

    let payload = {};
    try {
      payload = JSON.parse(event.body || '{}');
    } catch (parseError) {
      return send(400, { ok: false, error: 'Invalid JSON body.' });
    }

    const content = buildDiscordMessage(payload);
    const discordResult = await postToDiscord(content);

    return send(200, {
      ok: true,
      mode: discordResult.mode,
      messageId: discordResult.messageId,
      type: payload.type || 'generated_password'
    });
  } catch (error) {
    if (error instanceof HttpError) {
      return send(error.statusCode, { ok: false, error: error.message });
    }
    return send(500, { ok: false, error: error.message || 'Unknown error.' });
  }
};
