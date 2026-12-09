import https from 'https';

/**
 * Safe, read-only secret verifier.
 * Only checks authentication validity without performing any modifications.
 */

const MAX_BODY_BYTES = 64 * 1024;

/** Resolves { status, body }: status 0 on network error or timeout; body is capped at 64 KB. */
function defaultRequest(options) {
  return new Promise((resolve) => {
    const req = https.request({
      ...options,
      timeout: 3000
    }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        if (body.length < MAX_BODY_BYTES) body += chunk;
      });
      res.on('end', () => resolve({ status: res.statusCode, body: body.slice(0, MAX_BODY_BYTES) }));
      res.on('error', () => resolve({ status: 0, body: '' }));
    });

    req.on('error', () => resolve({ status: 0, body: '' }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ status: 0, body: '' });
    });
    req.end();
  });
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** `request` is injectable for tests; it receives https.request options and resolves { status, body }. */
export async function verifySecret(finding, { request: checkHttps = defaultRequest } = {}) {
  const secret = finding.rawSecret;
  if (!secret) return null;

  try {
    // 1. GitHub Personal Access Token (supports both fine-grained and classic)
    if (finding.secretType === 'github_pat') {
      const res = await checkHttps({
        hostname: 'api.github.com',
        path: '/user',
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${secret}`,
          'User-Agent': 'AuthWarden-Scanner'
        }
      });
      if (res.status === 200) return { verified: true, message: 'Active GitHub Token (200 OK)' };
      if (res.status === 401) return { verified: false, message: 'Revoked / Invalid Token (401)' };
    }

    // 2. Stripe Secret Key
    if (finding.secretType === 'stripe_key') {
      const res = await checkHttps({
        hostname: 'api.stripe.com',
        path: '/v1/balance',
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${secret}`,
          'User-Agent': 'AuthWarden-Scanner'
        }
      });
      if (res.status === 200) return { verified: true, message: 'Active Stripe Key (200 OK)' };
      if (res.status === 401) return { verified: false, message: 'Invalid / Revoked Stripe Key' };
    }

    // 3. OpenAI Key
    if (finding.secretType === 'openai_key') {
      const res = await checkHttps({
        hostname: 'api.openai.com',
        path: '/v1/models',
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${secret}`,
          'User-Agent': 'AuthWarden-Scanner'
        }
      });
      if (res.status === 200) return { verified: true, message: 'Active OpenAI Key (200 OK)' };
      if (res.status === 401) return { verified: false, message: 'Invalid / Expired OpenAI Key' };
    }

    // 4. Anthropic API Key
    if (finding.secretType === 'anthropic_key') {
      const res = await checkHttps({
        hostname: 'api.anthropic.com',
        path: '/v1/models',
        method: 'GET',
        headers: {
          'x-api-key': secret,
          'anthropic-version': '2023-06-01',
          'User-Agent': 'AuthWarden-Scanner'
        }
      });
      if (res.status === 200) return { verified: true, message: 'Active Anthropic Key (200 OK)' };
      if (res.status === 401) return { verified: false, message: 'Invalid / Revoked Anthropic Key' };
    }

    // 5. Slack Bot / User Token
    if (finding.secretType === 'slack_token' && secret.startsWith('xoxb-')) {
      const res = await checkHttps({
        hostname: 'slack.com',
        path: '/api/auth.test',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${secret}`,
          'User-Agent': 'AuthWarden-Scanner'
        }
      });
      // auth.test answers HTTP 200 for bad tokens too ({"ok":false,"error":"invalid_auth"}): read the body
      const data = res.status === 200 ? parseJson(res.body) : null;
      if (data?.ok === true) return { verified: true, message: 'Active Slack Token (auth.test ok)' };
      if (data?.ok === false && /^(?:invalid_auth|token_revoked|token_expired|account_inactive|not_authed)$/.test(String(data.error))) {
        return { verified: false, message: `Invalid / Revoked Slack Token (${data.error})` };
      }
      if (res.status === 401 || res.status === 403) return { verified: false, message: 'Invalid / Revoked Slack Token' };
    }
  } catch {
    return null;
  }

  return null;
}
