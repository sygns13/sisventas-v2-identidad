// Utilidades de las pruebas del IdP (02-identidad T3). Corren en k6 dentro de la red de la v2 (kc-pruebas):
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
// Hasta T4 no existe sisventas-spa: los flujos de navegador usan el cliente público nativo account-console (PKCE S256)
export const CLIENT = 'account-console';
export const REDIRECT = `${REALM}/account/`;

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

function b64url(b64) { return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function rnd(n) { return b64url(encoding.b64encode(crypto.randomBytes(n))); }
// Contraseña que cumple la política (IDN-NF6), distinta en cada llamada
export function nuevaPassword() { return `Sv9!${rnd(12)}`; }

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
// Devuelve { estado: 'token' | 'error', tokens?, res?, pagina? }
export function iniciarAuth(jar) {
  const verifier = rnd(32);
  const challenge = b64url(crypto.sha256(verifier, 'base64'));
  const q = `response_type=code&client_id=${CLIENT}&redirect_uri=${encodeURIComponent(REDIRECT)}` +
    `&scope=openid&state=${rnd(12)}&nonce=${rnd(12)}&code_challenge=${challenge}&code_challenge_method=S256`;
  const res = web.get(`${OIDC}/auth?${q}`, { jar });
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

export function login(email, password) {
  const jar = new http.CookieJar();
  const { res: r0, verifier } = iniciarAuth(jar);
  if (r0.status !== 200) return { estado: 'error', res: r0 };
  let res = r0;
  // Con organizaciones en el realm, el paso Organization pide primero el email (R55); sin ellas, KC lo salta
  // y muestra el formulario de email + contraseña
  const dosPasos = !(res.body || '').includes('name="password"');
  if (dosPasos) {
    res = web.post(formAction(res), { username: email }, { jar, redirects: 0 });
    if (res.status !== 200 || !(res.body || '').includes('name="password"')) return { estado: 'error', res };
    res = web.post(formAction(res), { password, credentialId: '' }, { jar, redirects: 0 });
  } else {
    res = web.post(formAction(res), { username: email, password, credentialId: '' }, { jar, redirects: 0 });
  }
  const loc = location(res);
  if (res.status !== 302 || !loc || !loc.startsWith(REDIRECT)) return { estado: 'error', res };
  return Object.assign(canjearCodigo(loc, verifier), { dosPasos });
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
