// (a) claim tenant_id: compara las variantes de mapper con tokens reales (flujo de navegador + PKCE).
// Uso: docker compose run --rm k6 run --quiet /scripts/a-claims.js
import { check } from 'k6';
import { login, jwtPayload, PASS } from './lib.js';

export const options = { iterations: 1, vus: 1 };

const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';

function claims(user, scope) {
  const r = login(user, PASS, scope);
  if (r.estado !== 'token') return { error: r.estado, status: r.res && r.res.status };
  const p = jwtPayload(r.tokens.access_token);
  const keep = ['aud', 'azp', 'scope', 'tenant_id', 'tenant_id_o2', 'org', 'organization', 'roles', 'email'];
  const o = {};
  keep.forEach((k) => { if (p[k] !== undefined) o[k] = p[k]; });
  return o;
}

export default function () {
  const casos = [
    ['vend-a@a.test', 'openid sv-tenant-alias'],
    ['vend-a@a.test', 'openid sv-tenant-alias organization'],
    ['vend-a@a.test', 'openid sv-org-detalle'],
    ['vend-a@a.test', 'openid sv-tenant-o2'],
    ['vend-a@a.test', 'openid organization'],
    ['multi@x.test', 'openid sv-tenant-alias'],
    ['multi@x.test', `openid sv-tenant-alias organization:${B}`],
    ['multi@x.test', 'openid sv-tenant-alias organization'],
    ['plat@sv.test', 'openid sv-tenant-alias'],
    ['admin-b@b.test', 'openid sv-tenant-alias'],
  ];
  const out = {};
  for (const [u, s] of casos) {
    // plat@ exige TOTP (e): aquí solo interesa que no tenga tenant; se informa el estado
    out[`${u} | ${s}`] = claims(u, s);
  }
  console.log(JSON.stringify(out, null, 1));
  check(out, {
    'O1 alias: vend-a → tenant_id = A (string)': (o) => o['vend-a@a.test | openid sv-tenant-alias'].tenant_id === A,
    'O1 alias: admin-b → tenant_id = B': (o) => o['admin-b@b.test | openid sv-tenant-alias'].tenant_id === B,
    'O2: vend-a → tenant_id_o2 = A': (o) => o['vend-a@a.test | openid sv-tenant-o2'].tenant_id_o2 === A,
    'aud incluye sisventas-api': (o) => [].concat(o['vend-a@a.test | openid sv-tenant-alias'].aud).includes('sisventas-api'),
  });
}
