// Contrato de los tokens (02-identidad T4; design §2.1; H-IDN-01, H-IDN-07). Requiere semilla.js.
// Tokens reales con PKCE (sisventas-spa) para: vendedor del tenant A, admin del tenant B y platform-admin (con TOTP);
// client_credentials para svc-facturacion. Además: redirect_uri no registrada → rechazo.
// Uso: task k6 -- claims.js
import {
  opcionesBase, verificar, REALM, API_AUD, CLIENT, APP, TENANT_A, TENANT_B, U, adminToken, prepararUsuario, login,
  jwtPayload, jwtHeader, leerTenant, tokenServicio, authConRedirect, location, texto,
} from './lib.js';

export const options = opcionesBase;

// Claims comunes de un token de usuario (design §2.1)
function contratoUsuario(nombre, tok, email) {
  const h = jwtHeader(tok);
  const p = jwtPayload(tok);
  const tn = leerTenant(p);
  verificar(`${nombre}: firma RS256 con kid`, h.alg === 'RS256' && !!h.kid, h.alg);
  verificar(`${nombre}: iss del realm`, p.iss === REALM, p.iss);
  verificar(`${nombre}: aud contiene ${API_AUD}`, tn.aud.includes(API_AUD), JSON.stringify(p.aud));
  verificar(`${nombre}: azp = ${CLIENT}`, p.azp === CLIENT, p.azp);
  verificar(`${nombre}: sub, sid, exp - iat = 600`, !!p.sub && !!p.sid && p.exp - p.iat === 600, `(${p.exp - p.iat}s)`);
  verificar(`${nombre}: email y name`, p.email === email && !!p.name, `${p.email} / ${p.name}`);
  verificar(`${nombre}: sin roles por defecto (offline_access, uma_authorization, default-roles-*)`,
    !/offline_access|uma_authorization|default-roles-/.test(JSON.stringify(p)));
  verificar(`${nombre}: sin claims del legado (auth_level_*, user_email) ni tenant_id plano`,
    !('tenant_id' in p) && !('user_email' in p) && !Object.keys(p).some((k) => k.startsWith('auth_level')));
  return { p, tn };
}

function usuarioEmpresa(t, nombre, email, tenant, rol) {
  const { pass } = prepararUsuario(t, email);
  const l = login(email, pass);
  if (!verificar(`${nombre}: login PKCE → token`, l.estado === 'token', l.res ? `(${l.estado} ${l.res.status})` : l.estado)) return;
  const { p, tn } = contratoUsuario(nombre, l.tokens.access_token, email);
  verificar(`${nombre}: tenant con UNA clave = su tenant_id`, tn.claves === 1 && tn.tenantId === tenant, JSON.stringify(Object.keys(p.tenant || {})));
  verificar(`${nombre}: roles de empresa = [${rol}] (tenant[tenant_id].resource_access.${API_AUD})`,
    JSON.stringify(tn.rolesEmpresa) === JSON.stringify([rol]), JSON.stringify(tn.rolesEmpresa));
  verificar(`${nombre}: groups = [/rol-${rol}]`, JSON.stringify(tn.grupos) === JSON.stringify([`/rol-${rol}`]), JSON.stringify(tn.grupos));
  verificar(`${nombre}: claim roles (realm) vacío`, tn.rolesRealm.length === 0, JSON.stringify(p.roles));
  verificar(`${nombre}: sin roles de empresa fuera de tenant`,
    !((p.resource_access || {})[API_AUD]) && !JSON.stringify(p.realm_access || {}).includes('empresa-'));
  verificar(`${nombre}: id_token sin tenant ni roles`, !('tenant' in jwtPayload(l.tokens.id_token)) && !('roles' in jwtPayload(l.tokens.id_token)));
}

function plataforma(t) {
  const { pass } = prepararUsuario(t, U.plataforma, { sinOtp: true });
  const sin = login(U.plataforma, pass);
  verificar('platform-admin: sin TOTP no hay token (KC pide configurarlo)', sin.estado === 'config-otp', sin.estado);
  const l = login(U.plataforma, pass, { configurarOtp: true });
  if (!verificar('platform-admin: con TOTP → token', l.estado === 'token' && !!l.secreto, l.estado)) return;
  const { p, tn } = contratoUsuario('platform-admin', l.tokens.access_token, U.plataforma);
  verificar('platform-admin: roles = [platform-admin]', JSON.stringify(tn.rolesRealm) === '["platform-admin"]', JSON.stringify(p.roles));
  verificar('platform-admin: sin empresa en tenant', tn.claves === 0, JSON.stringify(p.tenant));
}

function servicio() {
  const r = tokenServicio('svc-facturacion', __ENV.SV_IDP_CLIENT_FACTURACION_SECRET);
  if (!verificar('svc-facturacion: client_credentials → token', r.status === 200, `(${r.status})`)) return;
  const tok = r.json('access_token');
  const p = jwtPayload(tok);
  verificar('svc-facturacion: RS256, iss del realm', jwtHeader(tok).alg === 'RS256' && p.iss === REALM);
  verificar('svc-facturacion: azp = svc-facturacion', p.azp === 'svc-facturacion', p.azp);
  verificar(`svc-facturacion: aud contiene ${API_AUD}`, [].concat(p.aud || []).includes(API_AUD), JSON.stringify(p.aud));
  verificar('svc-facturacion: sin tenant, roles, email ni refresh token',
    !('tenant' in p) && (p.roles || []).length === 0 && !p.email && !r.json('refresh_token'), JSON.stringify(Object.keys(p)));
  verificar('svc-facturacion: access de 10 min', p.exp - p.iat === 600, `(${p.exp - p.iat}s)`);
  const mal = tokenServicio('svc-facturacion', 'secreto-incorrecto');
  verificar('svc-facturacion: secreto incorrecto → 401', mal.status === 401, `(${mal.status})`);
  const spa = tokenServicio(CLIENT, '');
  verificar('sisventas-spa (público): sin client_credentials', spa.status === 400 || spa.status === 401, `(${spa.status})`);
}

function redirectNoRegistrada() {
  for (const uri of ['https://evil.test/', `${APP}.evil.test/`, `http://app.${APP.slice('https://app.'.length)}/`]) {
    const r = authConRedirect(uri);
    const loc = location(r) || '';
    verificar(`redirect_uri no registrada (${uri}) → rechazo sin redirigir`, r.status === 400 && !loc.startsWith(uri),
      `(${r.status}) ${texto(r).slice(0, 60)}`);
  }
}

export default function () {
  const t = adminToken();
  usuarioEmpresa(t, 'vendedor A', U.vendA, TENANT_A, 'vendedor');
  usuarioEmpresa(t, 'admin B', U.adminB, TENANT_B, 'empresa-admin');
  plataforma(t);
  servicio();
  redirectNoRegistrada();
}
