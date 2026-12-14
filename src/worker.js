import {studio,editor} from './private-pages.js';
const headers={'Cache-Control':'no-store, private','X-Robots-Tag':'noindex, nofollow','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'};
const reply=(body,status=200,type='text/plain; charset=utf-8')=>new Response(body,{status,headers:{...headers,'Content-Type':type}});
function bytes(s){if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error('Invalid encoding');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))}
const json=s=>JSON.parse(new TextDecoder().decode(bytes(s)));
async function authorized(request,env){
 const team=(env.ACCESS_TEAM_DOMAIN||'').trim().toLowerCase(),aud=(env.ACCESS_AUD||'').trim(),email=(env.STUDIO_ALLOWED_EMAIL||'').trim().toLowerCase();
 if(!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(team)||!aud||!email)return false;
 const token=request.headers.get('Cf-Access-Jwt-Assertion');if(!token||token.length>16000)return false;
 try{
  const parts=token.split('.');if(parts.length!==3)return false;
  const [a,b,c]=parts,h=json(a),p=json(b),now=Math.floor(Date.now()/1000),issuer='https://'+team;
  if(h.alg!=='RS256'||typeof h.kid!=='string'||p.iss!==issuer||!Array.isArray(p.aud)||!p.aud.includes(aud)||typeof p.exp!=='number'||p.exp<=now||(p.nbf!==undefined&&(typeof p.nbf!=='number'||p.nbf>now))||typeof p.email!=='string'||p.email.toLowerCase()!==email)return false;
  const res=await fetch(issuer+'/cdn-cgi/access/certs',{redirect:'error'});if(!res.ok)return false;
  const {keys}=await res.json();const jwk=keys.find(k=>k.kid===h.kid&&k.kty==='RSA');if(!jwk)return false;
  const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  return await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,bytes(c),new TextEncoder().encode(a+'.'+b));
 }catch{return false}
}
export default {async fetch(request,env){
 const url=new URL(request.url);let path;try{path=decodeURIComponent(url.pathname).replace(/\/+$/,'').toLowerCase()}catch{return reply('Invalid URL',400)}
 const aliases={'/studio':'/admin/studio','/studio.html':'/admin/studio','/editor':'/admin/editor','/editor.html':'/admin/editor'};
 if(Object.hasOwn(aliases,path)){return new Response(null,{status:302,headers:{...headers,Location:'https://spiralandsilver.com'+aliases[path]}})}
 if(path==='/admin'||path.startsWith('/admin/')){
  if(url.hostname!=='spiralandsilver.com')return reply('Not found',404);
  if(!['GET','HEAD'].includes(request.method))return reply('Method not allowed',405);
  if(!await authorized(request,env))return reply('Private studio — access is unavailable until Cloudflare Access is configured and you are signed in.',403);
  if(path==='/admin'||path==='/admin/studio')return reply(request.method==='HEAD'?null:studio,200,'text/html; charset=utf-8');
  if(path==='/admin/editor')return reply(request.method==='HEAD'?null:editor,200,'text/html; charset=utf-8');
  return reply('Not found',404);
 }
 return env.ASSETS.fetch(request);
}};