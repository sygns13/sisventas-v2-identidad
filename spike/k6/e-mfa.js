// (e) MFA TOTP condicionado por rol y por un indicador de la empresa (H-IDN-09), con el flujo browser-sv del realm.
// Idempotente: el setup borra las credenciales OTP y restablece los indicadores antes de probar.
// Uso: docker compose run --rm k6 run --quiet /scripts/e-mfa.js
import http from 'k6/http';
import { check, sleep } from 'k6';
import { login, adminToken, PASS, KC } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const ADM = `${KC}/admin/realms/sisventas`;
const B = '01938f00-0000-7000-8000-00000000e00b';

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

function orgId(t, alias) {
  return http.get(`${ADM}/organizations?max=100`, h(t)).json().find((o) => o.alias === alias).id; // search no filtra por alias
}

export function setup() {
  const t = adminToken();
  const r = {};
  for (const u of ['owner-a@a.test', 'admin-a@a.test', 'admin-b@b.test', 'vend-a@a.test', 'vend-b@b.test', 'plat@sv.test']) {
    const id = userId(t, u); borrarOtp(t, id); r[u] = id;
  }
  setAttr(t, r['admin-b@b.test'], { mfa_requerido: ['false'] });
  // Variante grupos de organización: admin2-b sin atributo propio, miembro de un grupo de la org B con mfa_requerido=true
  const ob = orgId(t, B);
  let a2 = http.get(`${ADM}/users?exact=true&username=admin2-b@b.test`, h(t)).json();
  if (a2.length === 0) {
    http.post(`${ADM}/users`, JSON.stringify({ username: 'admin2-b@b.test', email: 'admin2-b@b.test', firstName: 'Admin2', lastName: 'B',
      enabled: true, emailVerified: true, credentials: [{ type: 'password', value: PASS, temporary: false }] }), h(t));
    a2 = http.get(`${ADM}/users?exact=true&username=admin2-b@b.test`, h(t)).json();
  }
  const a2id = a2[0].id; borrarOtp(t, a2id);
  http.post(`${ADM}/organizations/${ob}/members`, JSON.stringify(a2id), h(t));
  const api = http.get(`${ADM}/clients?clientId=sisventas-api`, h(t)).json()[0].id;
  const rol = http.get(`${ADM}/clients/${api}/roles/empresa-admin`, h(t)).json();
  http.post(`${ADM}/users/${a2id}/role-mappings/clients/${api}`, JSON.stringify([rol]), h(t));
  let grupos = http.get(`${ADM}/organizations/${ob}/groups`, h(t));
  r.orgGroupsGet = grupos.status;
  let g = grupos.status === 200 ? grupos.json().find((x) => x.name === 'mfa') : null;
  if (grupos.status === 200 && !g) {
    const c = http.post(`${ADM}/organizations/${ob}/groups`, JSON.stringify({ name: 'mfa', attributes: { mfa_requerido: ['true'] } }), h(t));
    r.orgGroupCreate = c.status;
    g = http.get(`${ADM}/organizations/${ob}/groups`, h(t)).json().find((x) => x.name === 'mfa');
  }
  if (g) {
    r.orgGroup = g;
    r.orgGroupJoin = http.put(`${ADM}/organizations/${ob}/groups/${g.id}/members/${a2id}`, null, h(t)).status;
    if (r.orgGroupJoin >= 400) r.orgGroupJoinAlt = http.put(`${ADM}/users/${a2id}/groups/${g.id}`, null, h(t)).status;
  }
  return r;
}

export default function (ids) {
  const out = { setup: { orgGroupsGet: ids.orgGroupsGet, orgGroupCreate: ids.orgGroupCreate, orgGroup: ids.orgGroup, orgGroupJoin: ids.orgGroupJoin, orgGroupJoinAlt: ids.orgGroupJoinAlt } };
  const t = adminToken();

  // 1. Sin MFA: vendedor de A (empresa con MFA) y admin de B (empresa sin MFA) → token directo
  out.vendA = login('vend-a@a.test', PASS).estado;
  out.adminB = login('admin-b@b.test', PASS).estado;
  // 2. Con MFA: owner/admin de A y platform-admin → exige configurar TOTP; no hay token sin TOTP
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
  // 6. Variante: indicador en un grupo de la organización (include_group_attributes)
  out.admin2B_grupoOrg = login('admin2-b@b.test', PASS).estado;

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
