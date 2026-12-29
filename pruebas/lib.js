// Utilidades de las pruebas del IdP (02-identidad T3-T4) y del borde (T6). Corren en k6 dentro de la red de la v2 (kc-pruebas):
// - flujos de usuario por la URL pública https://auth.<dominio> (Traefik; TLS verificado con la CA de mkcert);
// - Admin API directa por http://keycloak:8080 (sv-internal);
// - API de Mailpit por http://mailpit:8025.
// Base: identidad/spike/k6/lib.js (T2). Sin dependencias externas.
import http from 'k6/http';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';
import { check, sleep } from 'k6';

export const DOMINIO = __ENV.SV_DOMINIO || 'sisventas.localhost';
export const BASE = `https://auth.${DOMINIO}`;
export const REALM = `${BASE}/realms/sisventas`;
export const OIDC = `${REALM}/protocol/openid-connect`;
export const KC_ADMIN = __ENV.KC_ADMIN_URL || 'http://keycloak:8080';
export const ADMIN_R = `${KC_ADMIN}/admin/realms/sisventas`;
export const MAILPIT = __ENV.MAILPIT_URL || 'http://mailpit:8025';
// Flujos de navegador con el cliente del SPA (público, PKCE S256). El redirect a la app no se sigue: se toma el code
export const CLIENT = 'sisventas-spa';
export const APP = `https://app.${DOMINIO}`;
export const REDIRECT = `${APP}/`;
export const API_AUD = 'sisventas-api';

// Datos SINTÉTICOS (semilla.js; solo local/CI): organizaciones (alias = tenant_id, R46) y usuarios (dominio .test)
export const TENANT_A = '01938f00-0000-7000-8000-00000000e00a';
export const TENANT_B = '01938f00-0000-7000-8000-00000000e00b';
export const U = {
  vendA: 'vend-a@a.test', // vendedor en A
  adminA: 'admin-a@a.test', // empresa-admin en A, mfa_requerido=true (H-IDN-09)
  duenoA: 'dueno-a@a.test', // empresa-owner en A, sin mfa_requerido (e2e del SPA, 14 T4)
  cajeroA: 'cajero-a@a.test', // cajero en A (14 T4)
  reportesA: 'reportes-a@a.test', // reportes-lectura en A (14 T4)
  adminB: 'admin-b@b.test', // empresa-admin en B
  almacenB: 'almacen-b@b.test', // almacenero en B (e2e de catalogo, 04 T9)
  multi: 'multi@x.test', // empresa-admin en A y vendedor en B (H-IDN-10)
  plataforma: 'plataforma@x.test', // platform-admin, sin empresa
};

// Peticiones a la URL pública (Traefik): pausa previa para quedar bajo sv-ratelimit-login (5/s por IP, ráfaga 10).
// La prueba ratelimit.js verifica justamente que se corte por encima de eso
export const web = {
  get(url, params) { sleep(0.25); return http.get(url, params); },
  post(url, body, params) { sleep(0.25); return http.post(url, body, params); },
};

// Cada prueba falla (código ≠ 0) si algún check falla
export const opcionesBase = { iterations: 1, vus: 1, thresholds: { checks: ['rate==1'] } };

export function verificar(nombre, ok, detalle = '') {
  check(null, { [nombre]: () => ok });
  console.log(`${ok ? '[OK]   ' : '[FALLA]'} ${nombre}${detalle ? ` ${detalle}` : ''}`);
  return ok;
}

export function b64url(b64) { return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function rnd(n) { return b64url(encoding.b64encode(crypto.randomBytes(n))); }
// Contraseña que cumple la política (IDN-NF6), distinta en cada llamada
export function nuevaPassword() { return `Sv9!${rnd(12)}`; }

// JWT armado a mano (tokens FALSOS para las pruebas de rechazo, T6): segmento base64url de un objeto
export function segmentoJWT(obj) { return b64url(encoding.b64encode(JSON.stringify(obj))); }
// Firma HS256 con un secreto: simula la falsificación al estilo del legado (clave simétrica)
export function firmarHS256(header, payload, secreto) {
  const datos = `${segmentoJWT(header)}.${segmentoJWT(payload)}`;
  return `${datos}.${b64url(crypto.hmac('sha256', secreto, datos, 'base64'))}`;
}

export function jwtPayload(tok) { return JSON.parse(encoding.b64decode(tok.split('.')[1], 'rawurl', 's')); }
export function jwtHeader(tok) { return JSON.parse(encoding.b64decode(tok.split('.')[0], 'rawurl', 's')); }

export function formAction(res) {
  const a = res.html().find('form').first().attr('action');
  return a ? a.replace(/&amp;/g, '&') : null;
}
export function location(res) { return res.headers.Location || res.headers.location || null; }
export function texto(res) { return res.html().find('body').text().replace(/\s+/g, ' ').trim(); }

// --- Admin API ---
export function adminToken() {
  const r = http.post(`${KC_ADMIN}/realms/master/protocol/openid-connect/token`, {
    grant_type: 'password', client_id: 'admin-cli', username: __ENV.SV_IDP_ADMIN_USER, password: __ENV.SV_IDP_ADMIN_PASSWORD,
  });
  if (r.status !== 200) throw new Error(`token de admin: ${r.status}`);
  return r.json('access_token');
}
export function hdr(t) { return { headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } }; }

// Usuario temporal de prueba (prefijo prueba-, dominio .test); se borra al final de cada prueba
export function crearUsuario(t, email, password) {
  const r = http.post(`${ADMIN_R}/users`, JSON.stringify({
    username: email, email, firstName: 'Prueba', lastName: 'T3', enabled: true, emailVerified: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  }), hdr(t));
  if (r.status !== 201) throw new Error(`crear usuario: ${r.status} ${r.body}`);
  return location(r).split('/').pop();
}
export function borrarUsuario(t, id) { if (id) http.del(`${ADMIN_R}/users/${id}`, null, hdr(t)); }

// --- Login por navegador (authorization code + PKCE S256), identity-first (paso Organization: email, luego contraseña) ---
function pkce() {
  const verifier = rnd(32);
  return { verifier, challenge: b64url(crypto.sha256(verifier, 'base64')) };
}
function urlAuth(challenge, scope, extra = '', redirect = REDIRECT) {
  return `${OIDC}/auth?response_type=code&client_id=${CLIENT}&redirect_uri=${encodeURIComponent(redirect)}` +
    `&scope=${encodeURIComponent(scope)}&state=${rnd(12)}&nonce=${rnd(12)}&code_challenge=${challenge}` +
    `&code_challenge_method=S256${extra}`;
}
export function iniciarAuth(jar, scope = 'openid') {
  const { verifier, challenge } = pkce();
  const res = web.get(urlAuth(challenge, scope), { jar });
  return { res, verifier };
}

export function canjearCodigo(loc, verifier) {
  const m = /[?&]code=([^&]+)/.exec(loc || '');
  if (!m) return { estado: 'error' };
  const tr = web.post(`${OIDC}/token`, {
    grant_type: 'authorization_code', client_id: CLIENT, code: m[1], redirect_uri: REDIRECT, code_verifier: verifier,
  });
  return tr.status === 200 ? { estado: 'token', tokens: tr.json() } : { estado: 'error', res: tr };
}

function oculto(res, name) {
  const v = res.html().find(`input[name=${name}]`).attr('value');
  return v === undefined ? null : v;
}
// TOTP (RFC 6238): KC usa el texto de totpSecret (UTF-8) como clave HMAC-SHA1, 6 dígitos, 30 s (base: spike/k6/lib.js)
export function totp(secret, offset = 0) {
  let c = Math.floor(Date.now() / 1000 / 30) + offset;
  const msg = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const h = new Uint8Array(crypto.hmac('sha1', secret, msg.buffer, 'binary'));
  const o = h[h.length - 1] & 0xf;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 1000000).padStart(6, '0');
}

// Devuelve { estado: 'token' | 'otp' | 'config-otp' | 'error', tokens?, res?, jar, dosPasos, secreto? }.
// opts.configurarOtp: si KC pide configurar TOTP, lo configura y devuelve el secreto; opts.otpSecret: resuelve el paso OTP.
// Sin esas opciones, el login se detiene en el paso de TOTP (no hay token).
export function login(email, password, opts = {}) {
  const jar = opts.jar || new http.CookieJar();
  const { res: r0, verifier } = iniciarAuth(jar, opts.scope || 'openid');
  if (r0.status !== 200) return { estado: 'error', res: r0, jar };
  let res = r0;
  // Con organizaciones en el realm, el paso Organization pide primero el email (R55); sin ellas, KC lo salta
  // y muestra el formulario de email + contraseña
  const dosPasos = !(res.body || '').includes('name="password"');
  if (dosPasos) {
    res = web.post(formAction(res), { username: email }, { jar, redirects: 0 });
    if (res.status !== 200 || !(res.body || '').includes('name="password"')) return { estado: 'error', res, jar };
    res = web.post(formAction(res), { password, credentialId: '' }, { jar, redirects: 0 });
  } else {
    res = web.post(formAction(res), { username: email, password, credentialId: '' }, { jar, redirects: 0 });
  }
  let secreto = null;
  for (let i = 0; i < 6; i++) {
    if (res.status === 302) {
      const l = location(res);
      if (l && l.startsWith(REDIRECT)) break;
      res = web.get(l, { jar, redirects: 0 }); // acción requerida u otro paso del IdP
      continue;
    }
    const body = res.body || '';
    if (res.status === 200 && body.includes('name="totpSecret"')) {
      if (!opts.configurarOtp) return { estado: 'config-otp', res, jar, dosPasos };
      secreto = oculto(res, 'totpSecret');
      res = web.post(formAction(res), { totp: totp(secreto), totpSecret: secreto, userLabel: 'prueba', mode: 'manual' },
        { jar, redirects: 0 });
      continue;
    }
    if (res.status === 200 && body.includes('id="otp"')) {
      if (!opts.otpSecret) return { estado: 'otp', res, jar, dosPasos };
      res = web.post(formAction(res), { otp: totp(opts.otpSecret) }, { jar, redirects: 0 });
      continue;
    }
    return { estado: 'error', res, jar, dosPasos };
  }
  const loc = location(res);
  if (res.status !== 302 || !loc || !loc.startsWith(REDIRECT)) return { estado: 'error', res, jar, dosPasos };
  return Object.assign(canjearCodigo(loc, verifier), { dosPasos, jar, secreto });
}

// Re-autorización con la sesión SSO (cookie en jar), sin formulario: prompt=none (selección de empresa, H-IDN-10).
// Devuelve { estado: 'token' | 'error-oidc' | 'error', tokens?, error? }
export function reauth(jar, scope, prompt = 'none') {
  const { verifier, challenge } = pkce();
  const res = web.get(urlAuth(challenge, scope, prompt ? `&prompt=${prompt}` : ''), { jar, redirects: 0 });
  const loc = location(res);
  if (!loc || !loc.startsWith(REDIRECT)) return { estado: 'error', res };
  const err = /[?&]error=([^&]+)/.exec(loc);
  if (err) return { estado: 'error-oidc', error: decodeURIComponent(err[1]) };
  return canjearCodigo(loc, verifier);
}

export function refrescar(refreshToken) {
  const tr = web.post(`${OIDC}/token`, { grant_type: 'refresh_token', client_id: CLIENT, refresh_token: refreshToken });
  return tr.status === 200 ? { estado: 'token', tokens: tr.json() } : { estado: 'error', res: tr };
}

// /auth con una redirect_uri arbitraria (prueba de redirect_uri no registrada)
export function authConRedirect(redirect) {
  const { challenge } = pkce();
  return web.get(urlAuth(challenge, 'openid', '', redirect), { redirects: 0 });
}

// client_credentials de una cuenta de servicio (secreto de plataforma/.env, pasado por kc-pruebas)
export function tokenServicio(clientId, secreto) {
  return web.post(`${OIDC}/token`, { grant_type: 'client_credentials', client_id: clientId, client_secret: secreto });
}

// Lo que hará libs-go/auth (design §5): tenant_id = la ÚNICA clave de tenant; roles de empresa = tenant[tid] de sisventas-api
export function leerTenant(p) {
  const ks = Object.keys(p.tenant || {});
  const tid = ks.length === 1 ? ks[0] : null;
  const ra = tid ? ((p.tenant[tid].resource_access || {})[API_AUD] || {}).roles || [] : [];
  const grupos = tid ? p.tenant[tid].groups || [] : [];
  return { claves: ks.length, tenantId: tid, rolesEmpresa: ra, grupos, rolesRealm: p.roles || [], aud: [].concat(p.aud || []) };
}

// --- Usuarios sintéticos de la semilla ---
export function idUsuario(t, email) {
  const l = http.get(`${ADMIN_R}/users?exact=true&username=${encodeURIComponent(email)}`, hdr(t)).json();
  if (!Array.isArray(l) || l.length !== 1) throw new Error(`falta ${email}: ¿corrió semilla.js?`);
  return l[0].id;
}
// Deja al usuario listo para una prueba: contraseña nueva al azar (no se versiona ninguna), sin bloqueo por fuerza bruta
// y, si se pide, sin OTP configurado. Devuelve { id, pass }
export function prepararUsuario(t, email, { sinOtp = false } = {}) {
  const id = idUsuario(t, email);
  const pass = nuevaPassword();
  const r = http.put(`${ADMIN_R}/users/${id}/reset-password`, JSON.stringify({ type: 'password', value: pass, temporary: false }), hdr(t));
  if (r.status !== 204) throw new Error(`reset-password ${email}: ${r.status} ${r.body}`);
  http.del(`${ADMIN_R}/attack-detection/brute-force/users/${id}`, null, hdr(t));
  if (sinOtp) {
    const creds = http.get(`${ADMIN_R}/users/${id}/credentials`, hdr(t)).json();
    creds.filter((c) => c.type === 'otp').forEach((c) => http.del(`${ADMIN_R}/users/${id}/credentials/${c.id}`, null, hdr(t)));
  }
  return { id, pass };
}
export function idOrg(t, alias) {
  const o = http.get(`${ADMIN_R}/organizations?max=1000`, hdr(t)).json().find((x) => x.alias === alias);
  if (!o) throw new Error(`falta la organización ${alias}: ¿corrió semilla.js?`);
  return o.id;
}

// Organización temporal (las reales las crea Organización, 03). Con ella el paso Organization se activa
export function crearOrg(t) {
  const alias = `prueba-${rnd(6).toLowerCase().replace(/[^a-z0-9]/g, 'x')}`;
  const r = http.post(`${ADMIN_R}/organizations`, JSON.stringify({ name: `Prueba ${alias}`, alias, enabled: true }), hdr(t));
  if (r.status !== 201) throw new Error(`crear organización: ${r.status} ${r.body}`);
  return location(r).split('/').pop();
}
export function borrarOrg(t, id) { if (id) http.del(`${ADMIN_R}/organizations/${id}`, null, hdr(t)); }

// --- Mailpit ---
export function borrarCorreos(email) {
  http.del(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${email}"`)}`);
}
// Espera (hasta ~15 s) un correo para email y devuelve el mensaje completo, o null
export function esperarCorreo(email) {
  for (let i = 0; i < 30; i++) {
    const r = http.get(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${email}"`)}`);
    const ms = r.status === 200 ? (r.json('messages') || []) : [];
    if (ms.length > 0) return http.get(`${MAILPIT}/api/v1/message/${ms[0].ID}`).json();
    sleep(0.5);
  }
  return null;
}
export function contarCorreos(email) {
  const r = http.get(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${email}"`)}`);
  return r.status === 200 ? (r.json('messages_count') || 0) : -1;
}
