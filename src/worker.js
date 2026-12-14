import { studio, editor } from './private-pages.js';

const headers = {
  'Cache-Control': 'no-store, private',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
};

const reply = (body, status = 200, type = 'text/plain; charset=utf-8') =>
  new Response(body, {
    status,
    headers: { ...headers, 'Content-Type': type },
  });

function decodeBase64Url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('invalid-base64url');
  }
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

function decodeJsonSegment(value) {
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(value)));
}

async function authorize(request, env) {
  const rawTeam = String(env.ACCESS_TEAM_DOMAIN || '').trim();
  const team = rawTeam
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '')
    .toLowerCase();
  const audience = String(env.ACCESS_AUD || '').trim();
  const allowedEmail = String(env.STUDIO_ALLOWED_EMAIL || '').trim().toLowerCase();

  if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(team)) {
    return { ok: false, reason: 'configuration-team-domain' };
  }
  if (!audience) {
    return { ok: false, reason: 'configuration-audience' };
  }
  if (!allowedEmail) {
    return { ok: false, reason: 'configuration-allowed-email' };
  }

  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token) {
    return { ok: false, reason: 'missing-access-jwt' };
  }
  if (token.length > 16000) {
    return { ok: false, reason: 'access-jwt-too-large' };
  }

  let verificationStage = 'decode-jwt';
  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { ok: false, reason: 'malformed-access-jwt' };
    }

    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    const jwtHeader = decodeJsonSegment(encodedHeader);
    const payload = decodeJsonSegment(encodedPayload);
    const now = Math.floor(Date.now() / 1000);
    const issuer = `https://${team}`;

    if (jwtHeader.alg !== 'RS256' || typeof jwtHeader.kid !== 'string') {
      return { ok: false, reason: 'unsupported-jwt-header' };
    }
    if (payload.iss !== issuer) {
      return { ok: false, reason: 'issuer-mismatch' };
    }

    // JWT audience is permitted to be either a string or an array of strings.
    const audienceMatches = Array.isArray(payload.aud)
      ? payload.aud.includes(audience)
      : payload.aud === audience;
    if (!audienceMatches) {
      return { ok: false, reason: 'audience-mismatch' };
    }

    // Allow a small clock-skew window while still rejecting expired/future tokens.
    if (typeof payload.exp !== 'number' || payload.exp < now - 60) {
      return { ok: false, reason: 'token-expired-or-missing-expiry' };
    }
    if (payload.nbf !== undefined &&
        (typeof payload.nbf !== 'number' || payload.nbf > now + 60)) {
      return { ok: false, reason: 'token-not-yet-valid' };
    }
    if (typeof payload.email !== 'string' ||
        payload.email.trim().toLowerCase() !== allowedEmail) {
      return { ok: false, reason: 'email-mismatch' };
    }

    verificationStage = 'fetch-signing-keys';
    const certsResponse = await fetch(`${issuer}/cdn-cgi/access/certs`, {
      headers: { Accept: 'application/json' },
      redirect: 'error',
    });
    if (!certsResponse.ok) {
      return { ok: false, reason: `signing-keys-unavailable-${certsResponse.status}` };
    }

    verificationStage = 'read-signing-keys';
    const certSet = await certsResponse.json();
    if (!Array.isArray(certSet.keys)) {
      return { ok: false, reason: 'signing-keys-invalid-response' };
    }

    const jwk = certSet.keys.find((key) =>
      key.kid === jwtHeader.kid &&
      key.kty === 'RSA' &&
      (!key.alg || key.alg === 'RS256') &&
      (!key.use || key.use === 'sig')
    );
    if (!jwk) {
      return { ok: false, reason: 'signing-key-not-found' };
    }

    verificationStage = 'import-signing-key';
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );

    verificationStage = 'decode-signature';
    const signature = decodeBase64Url(encodedSignature);

    verificationStage = 'verify-signature';
    const signatureValid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      publicKey,
      signature,
      new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
    );

    if (!signatureValid) {
      return { ok: false, reason: 'signature-invalid' };
    }

    return { ok: true };
  } catch (error) {
    // Report only a safe stage and standard error name; never expose token or claims.
    const errorName = /^[A-Za-z]+$/.test(error?.name || '') ? error.name : 'Error';
    return {
      ok: false,
      reason: `verification-${verificationStage}-${errorName}`,
    };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let path;

    try {
      path = decodeURIComponent(url.pathname).replace(/\/+$/, '').toLowerCase();
    } catch {
      return reply('Invalid URL', 400);
    }

    const aliases = {
      '/studio': '/admin/studio',
      '/studio.html': '/admin/studio',
      '/editor': '/admin/editor',
      '/editor.html': '/admin/editor',
    };

    if (Object.hasOwn(aliases, path)) {
      return new Response(null, {
        status: 302,
        headers: { ...headers, Location: `https://spiralandsilver.com${aliases[path]}` },
      });
    }

    if (path === '/admin' || path.startsWith('/admin/')) {
      if (url.hostname !== 'spiralandsilver.com') {
        return reply('Not found', 404);
      }
      if (!['GET', 'HEAD'].includes(request.method)) {
        return reply('Method not allowed', 405);
      }

      const auth = await authorize(request, env);
      if (!auth.ok) {
        // This reason code contains no token, email, or other identity information.
        return reply(
          `Private studio authentication check failed (${auth.reason}).`,
          403,
        );
      }

      if (path === '/admin' || path === '/admin/studio') {
        return reply(request.method === 'HEAD' ? null : studio, 200, 'text/html; charset=utf-8');
      }
      if (path === '/admin/editor') {
        return reply(request.method === 'HEAD' ? null : editor, 200, 'text/html; charset=utf-8');
      }
      return reply('Not found', 404);
    }

    return env.ASSETS.fetch(request);
  },
};
