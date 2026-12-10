// Utilidades del spike: login por navegador (authorization code + PKCE S256) contra el formulario de Keycloak,
// cálculo de TOTP (RFC 6238) y decodificación de JWT. Sin dependencias externas.
import http from 'k6/http';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';

export const KC = __ENV.KC_URL || 'http://keycloak:8080';
export const REALM = `${KC}/realms/sisventas`;
export const OIDC = `${REALM}/protocol/openid-connect`;
export const CLIENT = 'sisventas-spa';
export const REDIRECT = 'http://app.spike.test/cb';
export const PASS = __ENV.SPIKE_USER_PASSWORD;

function b64url(b64) { return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function rnd(n) { return b64url(encoding.b64encode(crypto.randomBytes(n))); }

export function jwtPayload(tok) {
  return JSON.parse(encoding.b64decode(tok.split('.')[1], 'rawurl', 's'));
}

function hidden(res, name) {
  const v = res.html().find(`input[name=${name}]`).attr('value');
  return v === undefined ? null : v;
}
function formAction(res) {
  const a = res.html().find('form').first().attr('action');
  return a ? a.replace(/&amp;/g, '&') : null;
}
function location(res) { return res.headers.Location || res.headers.location || null; }

// TOTP: KC usa el texto de totpSecret (UTF-8) como clave HMAC-SHA1, 6 dígitos, 30 s
export function totp(secret, offset = 0) {
  let c = Math.floor(Date.now() / 1000 / 30) + offset;
  const msg = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const h = new Uint8Array(crypto.hmac('sha1', secret, msg.buffer, 'binary'));
  const o = h[h.length - 1] & 0xf;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 1000000).padStart(6, '0');
}

// Devuelve { estado, tokens?, pagina?, res? }. estado: 'token' | 'otp' | 'config-otp' | 'error'.
// opts.otpSecret: si se da, resuelve el paso OTP; opts.configurarOtp: si true, configura TOTP y devuelve el secreto.
export function login(username, password, scope = 'openid', opts = {}) {
  const jar = opts.jar || new http.CookieJar();
  const verifier = rnd(32);
  const challenge = b64url(crypto.sha256(verifier, 'base64'));
  const state = rnd(12);
  const q = `response_type=code&client_id=${CLIENT}&redirect_uri=${encodeURIComponent(REDIRECT)}` +
    `&scope=${encodeURIComponent(scope)}&state=${state}&nonce=${rnd(12)}&code_challenge=${challenge}&code_challenge_method=S256`;
  let res = http.get(`${OIDC}/auth?${q}`, { jar, tags: { paso: 'auth' } });
  if (res.status !== 200) return { estado: 'error', res };
  // Formulario de una página (usuario + contraseña) o identity-first (primero el usuario, luego la contraseña:
  // flujo con el paso "Organization" de KC)
  if (!(res.body || '').includes('name="password"')) {
    res = http.post(formAction(res), { username }, { jar, redirects: 0, tags: { paso: 'usuario' } });
    if (res.status !== 200 || !(res.body || '').includes('name="password"')) return { estado: 'error', res };
    res = http.post(formAction(res), { password, credentialId: '' }, { jar, redirects: 0, tags: { paso: 'password' } });
  } else {
    res = http.post(formAction(res), { username, password, credentialId: '' },
      { jar, redirects: 0, tags: { paso: 'password' } });
  }
  let secreto = null;
  let pasosOtp = 0;
  for (let i = 0; i < 4; i++) {
    if (res.status === 302) {
      const l = location(res);
      if (l && l.startsWith(REDIRECT)) break;
      res = http.get(l, { jar, redirects: 0, tags: { paso: 'redir' } }); // acción requerida u otro paso del IdP
      i--;
      continue;
    }
    const body = res.body || '';
    if (res.status === 200 && body.includes('name="totpSecret"')) {
      if (!opts.configurarOtp) return { estado: 'config-otp', res };
      secreto = hidden(res, 'totpSecret');
      res = http.post(formAction(res), { totp: totp(secreto), totpSecret: secreto, userLabel: 'spike', mode: 'manual' },
        { jar, redirects: 0, tags: { paso: 'config-otp' } });
      continue;
    }
    if (res.status === 200 && body.includes('id="otp"')) {
      pasosOtp++;
      if (!opts.otpSecret) return { estado: 'otp', res };
      res = http.post(formAction(res), { otp: totp(opts.otpSecret) }, { jar, redirects: 0, tags: { paso: 'otp' } });
      continue;
    }
    return { estado: 'error', res };
  }
  const loc = location(res);
  if (!loc || !loc.startsWith(REDIRECT)) return { estado: 'error', res };
  const code = /[?&]code=([^&]+)/.exec(loc)[1];
  const tr = http.post(`${OIDC}/token`, {
    grant_type: 'authorization_code', client_id: CLIENT, code, redirect_uri: REDIRECT, code_verifier: verifier,
  }, { tags: { paso: 'token' } });
  if (tr.status !== 200) return { estado: 'error', res: tr };
  return { estado: 'token', tokens: tr.json(), secreto, jar, pasosOtp };
}

// Re-autorización con la sesión SSO existente (cookie en jar), sin formulario: prompt=none.
// Devuelve { estado: 'token' | 'error-oidc' | 'error', tokens?, error?, res? }.
export function reauth(jar, scope, prompt = 'none') {
  const verifier = rnd(32);
  const challenge = b64url(crypto.sha256(verifier, 'base64'));
  const q = `response_type=code&client_id=${CLIENT}&redirect_uri=${encodeURIComponent(REDIRECT)}` +
    `&scope=${encodeURIComponent(scope)}&state=${rnd(12)}&nonce=${rnd(12)}&code_challenge=${challenge}&code_challenge_method=S256` +
    (prompt ? `&prompt=${prompt}` : '');
  const res = http.get(`${OIDC}/auth?${q}`, { jar, redirects: 0, tags: { paso: 'reauth' } });
  const loc = location(res);
  if (!loc || !loc.startsWith(REDIRECT)) return { estado: 'error', res };
  const err = /[?&]error=([^&]+)/.exec(loc);
  if (err) return { estado: 'error-oidc', error: decodeURIComponent(err[1]), desc: decodeURIComponent((/error_description=([^&]+)/.exec(loc) || [, ''])[1].replace(/\+/g, ' ')) };
  const code = /[?&]code=([^&]+)/.exec(loc)[1];
  const tr = http.post(`${OIDC}/token`, {
    grant_type: 'authorization_code', client_id: CLIENT, code, redirect_uri: REDIRECT, code_verifier: verifier,
  }, { tags: { paso: 'token' } });
  if (tr.status !== 200) return { estado: 'error', res: tr };
  return { estado: 'token', tokens: tr.json() };
}

export function refrescar(refreshToken) {
  const tr = http.post(`${OIDC}/token`, { grant_type: 'refresh_token', client_id: CLIENT, refresh_token: refreshToken });
  return tr.status === 200 ? { estado: 'token', tokens: tr.json() } : { estado: 'error', res: tr };
}

export function adminToken() {
  const r = http.post(`${KC}/realms/master/protocol/openid-connect/token`, {
    grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: __ENV.SPIKE_KC_ADMIN_PASSWORD,
  });
  return r.json('access_token');
}

// Lo que haría libs-go/auth: tenant_id = la única clave de "tenant"; roles de empresa = tenant[tid].resource_access.sisventas-api.roles
export function leerTenant(p) {
  const ks = Object.keys(p.tenant || {});
  const tid = ks.length === 1 ? ks[0] : null;
  const ra = tid ? ((p.tenant[tid].resource_access || {})['sisventas-api'] || {}).roles || [] : [];
  return { claves: ks.length, tenant_id: tid, rolesEmpresa: ra, rolesRealm: p.roles || [], aud: [].concat(p.aud || []), tenant_id_o2: p.tenant_id_o2 };
}
