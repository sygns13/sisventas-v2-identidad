// (e) MFA TOTP (H-IDN-09) con el flujo browser-sv del realm. Desde a2 (R54): platform-admin por rol de realm; MFA de empresa
// SOLO por el atributo mfa_requerido (los roles de empresa vienen de grupos de organización: conditional-user-role no los ve).
// Idempotente: el setup borra las credenciales OTP y restablece los indicadores antes de probar.
// Uso: docker compose run --rm k6 run --quiet /scripts/e-mfa.js
import http from 'k6/http';
import { check, sleep } from 'k6';
import { login, adminToken, PASS, KC } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const ADM = `${KC}/admin/realms/sisventas`;

function h(t) { return { headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } }; }
function userId(t, u) { return http.get(`${ADM}/users?exact=true&username=${encodeURIComponent(u)}`, h(t)).json()[0].id; }
function borrarOtp(t, id) {
  http.get(`${ADM}/users/${id}/credentials`, h(t)).json()
    .filter((c) => c.type === 'otp').forEach((c) => http.del(`${ADM}/users/${id}/credentials/${c.id}`, null, h(t)));
}
function setAttr(t, id, attrs) {
  const u = http.get(`${ADM}/users/${id}`, h(t)).json();
  u.attributes = Object.assign(u.attributes || {}, attrs);
  return http.put(`${ADM}/users/${id}`, JSON.stringify(u), h(t)).status;
}
// Espera al siguiente periodo TOTP: KC rechaza reusar un código ya usado (anti-replay)
function siguientePeriodo() { sleep(30 - ((Date.now() / 1000) % 30) + 1); }

export function setup() {
  const t = adminToken();
  const r = {};
  for (const u of ['owner-a@a.test', 'admin-a@a.test', 'admin-b@b.test', 'vend-a@a.test', 'vend-b@b.test', 'plat@sv.test']) {
    const id = userId(t, u); borrarOtp(t, id); r[u] = id;
  }
  setAttr(t, r['admin-b@b.test'], { mfa_requerido: ['false'] });
  return r;
}

export default function (ids) {
  const out = {};
  const t = adminToken();

  // 1. Sin MFA: vendedor de A (empresa con MFA) y admin de B (empresa sin MFA) → token directo
  out.vendA = login('vend-a@a.test', PASS).estado;
  out.adminB = login('admin-b@b.test', PASS).estado;
  // 2. Con MFA: owner/admin de A (rol solo por grupo de org + mfa_requerido=true) y platform-admin → exige configurar TOTP
  out.ownerA_sinOtp = login('owner-a@a.test', PASS).estado;
  out.adminA_sinOtp = login('admin-a@a.test', PASS).estado;
  out.plat_sinOtp = login('plat@sv.test', PASS).estado;
  // 3. Configura TOTP y obtiene token; luego segundo login: un solo paso OTP (sin doble pedido)
  const cfg = login('owner-a@a.test', PASS, 'openid', { configurarOtp: true });
  out.ownerA_config = cfg.estado;
  const cfgP = login('plat@sv.test', PASS, 'openid', { configurarOtp: true });
  out.plat_config = cfgP.estado;
  siguientePeriodo();
  const r2 = login('owner-a@a.test', PASS, 'openid', { otpSecret: cfg.secreto });
  out.ownerA_relogin = `${r2.estado}, pasosOtp=${r2.pasosOtp}`;
  const r3 = login('plat@sv.test', PASS, 'openid', { otpSecret: cfgP.secreto });
  out.plat_relogin = `${r3.estado}, pasosOtp=${r3.pasosOtp}`;
  out.ownerA_otpIncorrecto = login('owner-a@a.test', PASS, 'openid', { otpSecret: 'secreto-falso' }).estado;
  // 4. Opcional: vendedor de B configura TOTP por voluntad (acción requerida) → luego se le pide
  const vb = userId(t, 'vend-b@b.test');
  const u = http.get(`${ADM}/users/${vb}`, h(t)).json();
  u.requiredActions = ['CONFIGURE_TOTP'];
  http.put(`${ADM}/users/${vb}`, JSON.stringify(u), h(t));
  const cv = login('vend-b@b.test', PASS, 'openid', { configurarOtp: true });
  out.vendB_config = cv.estado;
  siguientePeriodo();
  out.vendB_sinCodigo = login('vend-b@b.test', PASS).estado;
  const rv = login('vend-b@b.test', PASS, 'openid', { otpSecret: cv.secreto });
  out.vendB_relogin = `${rv.estado}, pasosOtp=${rv.pasosOtp}`;
  // 5. La empresa B activa MFA: Organización (svc-organizacion) marca a sus owner/admin → el siguiente login lo exige
  out.toggleB = setAttr(t, userId(t, 'admin-b@b.test'), { mfa_requerido: ['true'] });
  out.adminB_trasActivar = login('admin-b@b.test', PASS).estado;

  console.log(JSON.stringify(out, null, 1));
  check(out, {
    'vendedor A sin MFA → token': (o) => o.vendA === 'token',
    'admin B (empresa sin MFA) → token': (o) => o.adminB === 'token',
    'owner A sin TOTP → no hay token (config-otp)': (o) => o.ownerA_sinOtp === 'config-otp',
    'admin A sin TOTP → config-otp': (o) => o.adminA_sinOtp === 'config-otp',
    'platform-admin sin TOTP → config-otp': (o) => o.plat_sinOtp === 'config-otp',
    'owner A configura TOTP → token': (o) => o.ownerA_config === 'token',
    'owner A relogin: un solo OTP': (o) => o.ownerA_relogin === 'token, pasosOtp=1',
    'platform-admin relogin: un solo OTP': (o) => o.plat_relogin === 'token, pasosOtp=1',
    'OTP incorrecto → sin token': (o) => o.ownerA_otpIncorrecto !== 'token',
    'opcional: vendedor B con TOTP → se le pide': (o) => o.vendB_sinCodigo === 'otp' && o.vendB_relogin === 'token, pasosOtp=1',
    'empresa B activa MFA → admin B exige TOTP': (o) => o.adminB_trasActivar === 'config-otp',
  });
}
