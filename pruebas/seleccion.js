// Elegir y cambiar de empresa (02-identidad T4; H-IDN-10, R53-R57; design §6.1). Requiere semilla.js.
// Base: spike/k6/a2-seleccion.js. Flujo del SPA:
//   1. login normal: tenant trae la empresa solo si el usuario tiene UNA;
//   2. el SPA lista las empresas con la Account API (GET /realms/sisventas/account/organizations);
//   3. elige: /auth con prompt=none y scope "openid organization:<tenant_id>" (sin contraseña) → un token por empresa con
//      los roles de esa empresa; el refresh la conserva; una empresa ajena se rechaza.
// Uso: task k6 -- seleccion.js
import http from 'k6/http';
import {
  opcionesBase, verificar, web, REALM, TENANT_A, TENANT_B, U, ADMIN_R, adminToken, hdr, prepararUsuario, idOrg, login,
  reauth, refrescar, jwtPayload, leerTenant,
} from './lib.js';

export const options = opcionesBase;

const ab = (s) => String(s).split(TENANT_A).join('A').split(TENANT_B).join('B');
function tenant(x) {
  if (x.estado !== 'token') return `${x.estado}:${x.error || ''}`;
  const tn = leerTenant(jwtPayload(x.tokens.access_token));
  return tn.claves === 1 ? ab(tn.tenantId) : `claves=${tn.claves}`;
}
const roles = (x) => (x.estado === 'token' ? leerTenant(jwtPayload(x.tokens.access_token)).rolesEmpresa.join(',') : '-');
function empresas(tok) {
  const r = web.get(`${REALM}/account/organizations`, { headers: { Authorization: `Bearer ${tok}`, Accept: 'application/json' } });
  return r.status === 200 ? r.json().map((o) => `${o.name}=${ab(o.alias)}`) : [`http ${r.status}`];
}

export default function () {
  const t = adminToken();
  const v = prepararUsuario(t, U.vendA);
  const m = prepararUsuario(t, U.multi);

  // --- Usuario de UNA empresa: tenant directo, sin selector ---
  const lv = login(U.vendA, v.pass);
  verificar('una empresa: login → tenant A', tenant(lv) === 'A', tenant(lv));
  if (lv.estado === 'token') {
    const e = empresas(lv.tokens.access_token);
    verificar('una empresa: Account API lista 1 empresa', e.length === 1 && e[0].endsWith('=A'), JSON.stringify(e));
  }
  const ajena = reauth(lv.jar, `openid organization:${TENANT_B}`);
  verificar('empresa ajena (organization:B) → rechazada', ajena.estado === 'error-oidc', tenant(ajena));

  // --- Usuario de DOS empresas ---
  const lm = login(U.multi, m.pass);
  verificar('dos empresas: login sin empresa (tenant vacío)', tenant(lm) === 'claves=0', tenant(lm));
  if (lm.estado !== 'token') return;
  const e = empresas(lm.tokens.access_token);
  verificar('dos empresas: Account API lista 2 con razón social', e.length === 2 && e.every((x) => /S\.A\.C\.=[AB]$/.test(x)), JSON.stringify(e));

  // Antes de elegir, organization:* da 0 o 2 claves (nunca 1): libs-go/auth lo rechaza. El SPA nunca lo pide
  const comodin = reauth(lm.jar, 'openid organization:*');
  verificar('antes de elegir, organization:* → no da UNA empresa (0 o 2 claves)',
    comodin.estado !== 'token' || /^claves=[02]$/.test(tenant(comodin)), tenant(comodin));
  const eligeB = reauth(lm.jar, `openid organization:${TENANT_B}`);
  verificar('elige B sin contraseña (prompt=none) → tenant B', tenant(eligeB) === 'B', tenant(eligeB));
  verificar('roles en B = vendedor', roles(eligeB) === 'vendedor', roles(eligeB));
  if (eligeB.estado === 'token') {
    const rb = refrescar(eligeB.tokens.refresh_token);
    verificar('refresh conserva B', tenant(rb) === 'B', tenant(rb));
  }
  const cambiaA = reauth(lm.jar, `openid organization:${TENANT_A}`);
  verificar('cambia a A sin cerrar sesión → tenant A', tenant(cambiaA) === 'A', tenant(cambiaA));
  verificar('roles en A = empresa-admin', roles(cambiaA) === 'empresa-admin', roles(cambiaA));
  if (cambiaA.estado === 'token') {
    const ra = refrescar(cambiaA.tokens.refresh_token);
    verificar('refresh conserva A', tenant(ra) === 'A', tenant(ra));
  }

  // --- Empresa ajena para el usuario de dos empresas: organización temporal sin él ---
  const otra = http.post(`${ADMIN_R}/organizations`, JSON.stringify({ name: 'Prueba ajena', alias: `prueba-ajena-${Date.now()}`, enabled: true }), hdr(t));
  const otraId = (otra.headers.Location || otra.headers.location || '').split('/').pop();
  try {
    const alias = http.get(`${ADMIN_R}/organizations/${otraId}`, hdr(t)).json().alias;
    const r = reauth(lm.jar, `openid organization:${alias}`);
    verificar('dos empresas: organización de la que no es miembro → rechazada', r.estado === 'error-oidc', tenant(r));
  } finally {
    if (otraId) http.del(`${ADMIN_R}/organizations/${otraId}`, null, hdr(t));
  }

  // --- Rol quitado en el IdP → el siguiente refresh ya no lo trae (Organización gestiona los grupos) ---
  const oa = idOrg(t, TENANT_A);
  const g = http.get(`${ADMIN_R}/organizations/${oa}/groups`, hdr(t)).json().find((x) => x.name === 'rol-empresa-admin');
  const rA = reauth(lm.jar, `openid organization:${TENANT_A}`);
  http.del(`${ADMIN_R}/organizations/${oa}/groups/${g.id}/members/${m.id}`, null, hdr(t));
  try {
    const rf = rA.estado === 'token' ? refrescar(rA.tokens.refresh_token) : rA;
    verificar('rol quitado → el refresh sale sin roles en A', tenant(rf) === 'A' && roles(rf) === '', `${tenant(rf)} [${roles(rf)}]`);
  } finally {
    http.put(`${ADMIN_R}/organizations/${oa}/groups/${g.id}/members/${m.id}`, null, hdr(t)); // restaura la semilla
  }
}
