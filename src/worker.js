import { editor } from './private-pages.js';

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


let deckArchivePromise;

async function getDeckArchive(env, origin) {
  if (!deckArchivePromise) {
    deckArchivePromise = (async () => {
      const archiveUrl = new URL('/horizons/spiral-horizons-deck-assets.zip', origin);
      const archiveResponse = await env.ASSETS.fetch(new Request(archiveUrl));
      if (!archiveResponse.ok) throw new Error('deck-archive-unavailable');
      return archiveResponse.arrayBuffer();
    })().catch((error) => {
      deckArchivePromise = null;
      throw error;
    });
  }
  return deckArchivePromise;
}

async function extractDeckImage(archiveBuffer, entryName) {
  const view = new DataView(archiveBuffer);
  const decoder = new TextDecoder();
  const minimumEnd = Math.max(0, archiveBuffer.byteLength - 65557);
  let endRecord = -1;

  for (let offset = archiveBuffer.byteLength - 22; offset >= minimumEnd; offset -= 1) {
    if (view.getUint32(offset, true) === 0x06054b50) {
      endRecord = offset;
      break;
    }
  }
  if (endRecord < 0) throw new Error('deck-zip-directory-not-found');

  const diskNumber = view.getUint16(endRecord + 4, true);
  const directoryDisk = view.getUint16(endRecord + 6, true);
  const entriesOnDisk = view.getUint16(endRecord + 8, true);
  const entryCount = view.getUint16(endRecord + 10, true);
  const directoryOffset = view.getUint32(endRecord + 16, true);
  if (diskNumber !== 0 || directoryDisk !== 0 || entriesOnDisk !== entryCount) {
    throw new Error('deck-zip-multidisk-not-supported');
  }

  let offset = directoryOffset;
  for (let index = 0; index < entryCount; index += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) {
      throw new Error('deck-zip-directory-entry-invalid');
    }
    const method = view.getUint16(offset + 10, true);
    const compressedSize = view.getUint32(offset + 20, true);
    const uncompressedSize = view.getUint32(offset + 24, true);
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    const localHeaderOffset = view.getUint32(offset + 42, true);
    const name = decoder.decode(new Uint8Array(archiveBuffer, offset + 46, nameLength));

    if (name === entryName) {
      if (view.getUint32(localHeaderOffset, true) !== 0x04034b50) {
        throw new Error('deck-zip-local-header-invalid');
      }
      const localNameLength = view.getUint16(localHeaderOffset + 26, true);
      const localExtraLength = view.getUint16(localHeaderOffset + 28, true);
      const dataOffset = localHeaderOffset + 30 + localNameLength + localExtraLength;
      const compressed = new Uint8Array(archiveBuffer, dataOffset, compressedSize);
      let imageBuffer;

      if (method === 0) {
        imageBuffer = compressed.slice().buffer;
      } else if (method === 8) {
        const stream = new Blob([compressed]).stream().pipeThrough(
          new DecompressionStream('deflate-raw')
        );
        imageBuffer = await new Response(stream).arrayBuffer();
      } else {
        throw new Error('deck-zip-compression-not-supported');
      }

      if (imageBuffer.byteLength !== uncompressedSize) {
        throw new Error('deck-zip-image-size-mismatch');
      }
      return imageBuffer;
    }

    offset += 46 + nameLength + extraLength + commentLength;
  }
  return null;
}

async function serveDeckImage(request, env, entryName) {
  if (!['GET', 'HEAD'].includes(request.method)) {
    return new Response('Method not allowed', { status: 405 });
  }

  const edgeCache = typeof caches !== 'undefined' ? caches.default : null;
  if (edgeCache && request.method === 'GET') {
    try {
      const cached = await edgeCache.match(request);
      if (cached) return cached;
    } catch {
      // Continue to the bundled archive if the edge cache is unavailable.
    }
  }

  try {
    const archive = await getDeckArchive(env, new URL(request.url).origin);
    const imageBuffer = await extractDeckImage(archive, entryName);
    if (!imageBuffer) return new Response('Deck image not found', { status: 404 });

    const response = new Response(request.method === 'HEAD' ? null : imageBuffer, {
      status: 200,
      headers: {
        'Content-Type': 'image/webp',
        'Content-Length': String(imageBuffer.byteLength),
        'Cache-Control': 'public, max-age=31536000, immutable',
        'X-Content-Type-Options': 'nosniff',
      },
    });

    if (edgeCache && request.method === 'GET') {
      try {
        await edgeCache.put(request, response.clone());
      } catch {
        // Browser caching remains available if the edge cache rejects this entry.
      }
    }
    return response;
  } catch {
    return new Response('Deck image could not be read', {
      status: 500,
      headers: {
        'Cache-Control': 'no-store',
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  }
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
      // Manual mode works on older Worker compatibility dates and never follows redirects.
      redirect: 'manual',
    });
    if (certsResponse.status >= 300 && certsResponse.status < 400) {
      return { ok: false, reason: 'signing-keys-unexpected-redirect' };
    }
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


const requestPackages={glimpse:'The Glimpse',thread:'The Thread',mirror:'The Mirror',spiral:'The Spiral',silver:'The Silver Thread',turning:'The Turning'};
const requestPrices={glimpse:7,thread:14,mirror:22,spiral:32,silver:25,turning:39};
const requestFormats={report:{name:'Written report only',price:0},phone:{name:'Written report + phone reading',price:150},video:{name:'Written report + video reading',price:200}};
const individualPackageIds=new Set(['glimpse','thread','mirror','spiral']);
const jsonReply=(body,status=200)=>reply(JSON.stringify(body),status,'application/json; charset=utf-8');
const emailPattern=/^[^\s@<>\r\n]+@[^\s@<>\r\n]+\.[^\s@<>\r\n]+$/;
async function sendReadingRequest(request,env) {
  if (request.method!=='POST') return jsonReply({ok:false},405);
  if (request.headers.get('Origin')!==new URL(request.url).origin || !request.headers.get('Content-Type')?.startsWith('application/json')) return jsonReply({ok:false},403);
  let data;
  try {
    const reader=request.body?.getReader();
    if(!reader) return jsonReply({ok:false},400);
    let size=0; const decoder=new TextDecoder(); let raw='';
    for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>6000){await reader.cancel();return jsonReply({ok:false},413)}raw+=decoder.decode(value,{stream:true})}
    raw+=decoder.decode();data=JSON.parse(raw);
  } catch {return jsonReply({ok:false},400)}
  if(!data || typeof data!=='object' || data.website || data.adult!==true || data.consent!==true || !Object.hasOwn(requestPackages,data.reading)) return jsonReply({ok:false},400);
  const format=data.format===undefined?'report':data.format;
  if(typeof format!=='string'||!Object.hasOwn(requestFormats,format)||(!individualPackageIds.has(data.reading)&&format!=='report')) return jsonReply({ok:false},400);
  const delivery=requestFormats[format];
  const fields={name:40,email:150,recipient:30,chapter:100,question:300,tone:60,closing:90};
  for(const [key,max] of Object.entries(fields)) {
    if(typeof data[key]!=='string' || !data[key].trim() || data[key].length>max || /[\r\n\u0000]/.test(data[key])) return jsonReply({ok:false},400);
    data[key]=data[key].trim();
  }
  const explore=typeof data.explore==='string'?data.explore.trim():'';
  if((data.explore!==undefined&&typeof data.explore!=='string')||explore.length>400||/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(explore)||(data.question==='Personal question'&&!explore)) return jsonReply({ok:false},400);
  if(!emailPattern.test(data.email)) return jsonReply({ok:false},400);
  if(env.REQUEST_RATE_LIMIT) {
    try {const result=await env.REQUEST_RATE_LIMIT.limit({key:request.headers.get('CF-Connecting-IP')||'unknown'});if(!result.success)return jsonReply({ok:false},429)}catch{return jsonReply({ok:false},503)}
  }
  // Default to the public business address. If it forwards to another mailbox,
  // REQUEST_EMAIL may be set privately to that mailbox's verified destination.
  const to=String(env.REQUEST_EMAIL||'tarot@spiralandsilver.com').trim();
  if(!emailPattern.test(to)||!env.REQUEST_MAIL) { console.warn('Reading request email binding or destination unavailable'); return jsonReply({ok:false},503); }
  const packageName=requestPackages[data.reading];
  const message=['New Spiral & Silver reading request','Reading: '+packageName+' (CA$'+requestPrices[data.reading]+(data.reading==='silver'?'/month':'')+')','Format: '+delivery.name,'Live add-on: CA$'+delivery.price,'Total: CA$'+(requestPrices[data.reading]+delivery.price)+(data.reading==='silver'?'/month':''),'Name: '+data.name,'Reply email: '+data.email,'Recipient: '+data.recipient,'Chapter: '+data.chapter,'Question: '+data.question,'In your own words: '+(explore||'Not provided'),'Tone: '+data.tone,'Closing reflection: '+data.closing,'Confirmed age 18+ and consent to email.',...(format!=='report'?['Please follow up by email to arrange the live session.']:[])].join('\n');
  try {
    await env.REQUEST_MAIL.send({to,from:'tarot@spiralandsilver.com',replyTo:data.email,subject:'New reading request — '+packageName+(format!=='report'?' / '+format:''),text:message});
    return jsonReply({ok:true});
  } catch(error) { const code=typeof error?.code==='string'&&/^E_[A-Z0-9_]{1,80}$/.test(error.code)?error.code:'send-failed'; console.warn('Reading request email delivery:',code); return jsonReply({ok:false},503); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let path;
    let decodedPath;

    try {
      decodedPath = decodeURIComponent(url.pathname).replace(/\/+$/, '');
      path = decodedPath.toLowerCase();
    } catch {
      return reply('Invalid URL', 400);
    }

    // Retire the older Strength face without changing the rest of the bundled deck.
    if (path === '/horizons/rws_tarot_08_strength.webp') {
      return new Response(null, { status: 302, headers: { Location: '/cards/strength-refined.webp', 'Cache-Control': 'no-store' } });
    }

    if (/^\/horizons\/[A-Za-z0-9_-]+\.webp$/i.test(decodedPath)) {
      return serveDeckImage(request, env, decodedPath.slice(1));
    }

    if (['/comics','/comics.html'].includes(path) || /^\/episode-0[123]-[^/]+\.webp$/.test(path)) return reply('Not found', 410);

    if (path === '/api/reading-request') return sendReadingRequest(request, env);
    if (['/studio','/studio.html','/reader-studio','/reader-studio.html','/admin/studio','/admin'].includes(path)) return reply('Reader’s Studio has been retired.', 410);

    const aliases = {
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

      if (path === '/admin/editor') {
        return reply(request.method === 'HEAD' ? null : editor, 200, 'text/html; charset=utf-8');
      }
      return reply('Not found', 404);
    }

    return env.ASSETS.fetch(request);
  },
};
