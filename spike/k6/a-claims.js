// (a) Claims del token. Desde a2 (R54): claim estructurado "tenant" = {"<tenant_id>": {resource_access: {sisventas-api: {roles}}, groups}}
// con UNA sola empresa (la única del usuario o la elegida con organization:<alias>); "roles" = solo roles de realm.
// Requiere k6/semilla-grupos.js. Uso: docker compose run --rm --no-deps k6 run --quiet /scripts/a-claims.js
import { check } from 'k6';
import { login, jwtPayload, leerTenant as leer, PASS } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';

function claims(user, scope) {
  const r = login(user, PASS, scope);
  if (r.estado !== 'token') return { error: r.estado, status: r.res && r.res.status };
  const p = jwtPayload(r.tokens.access_token);
  return Object.assign({ tenant: p.tenant }, leer(p));
}

export default function () {
  const casos = [
    ['vend-a@a.test', 'openid'],
    ['owner-a@a.test', 'openid'], // exige TOTP (e): aquí solo se informa el estado
    ['admin-b@b.test', 'openid'],
    ['multi@x.test', 'openid'],
    ['vend-a@a.test', 'openid sv-tenant-o2'],
  ];
  const out = {};
  for (const [u, s] of casos) out[`${u} | ${s}`] = claims(u, s);
  console.log(JSON.stringify(out, null, 1));
  const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  check(out, {
    'vend-a → tenant A con roles [vendedor]': (o) => o['vend-a@a.test | openid'].tenant_id === A && eq(o['vend-a@a.test | openid'].rolesEmpresa, ['vendedor']),
    'admin-b → tenant B con roles [empresa-admin]': (o) => o['admin-b@b.test | openid'].tenant_id === B && eq(o['admin-b@b.test | openid'].rolesEmpresa, ['empresa-admin']),
    'multi (2 empresas) → tenant vacío hasta elegir': (o) => o['multi@x.test | openid'].claves === 0,
    'roles (realm) sin roles de empresa': (o) => !o['vend-a@a.test | openid'].rolesRealm.includes('vendedor'),
    'O2 (plan B): vend-a → tenant_id_o2 = A': (o) => o['vend-a@a.test | openid sv-tenant-o2'].tenant_id_o2 === A,
    'aud incluye sisventas-api': (o) => o['vend-a@a.test | openid'].aud.includes('sisventas-api'),
  });
}
