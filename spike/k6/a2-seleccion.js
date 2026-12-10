// (a2) Usuario en varias empresas, empresa elegida en el SPA después del login (R53, P-SEG-05).
// Flujo del SPA verificado:
//   1. login normal (scope openid): tenant_id sale solo si el usuario tiene UNA empresa (scope por defecto sv-tenant-alias);
//   2. el SPA lista las empresas del usuario con la Account API de KC (GET /realms/sisventas/account/organizations);
//   3. si hay más de una, el usuario elige; el SPA pide un token nuevo SIN contraseña: /auth con prompt=none y
//      scope "openid organization:<alias>" → tenant_id = alias elegido; el refresh lo conserva;
//   4. cambiar de empresa = repetir el paso 3 con otro alias.
// Uso: docker compose run --rm --no-deps k6 run --quiet /scripts/a2-seleccion.js
import http from 'k6/http';
import { check } from 'k6';
import { login, reauth, refrescar, jwtPayload, PASS, REALM } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';
const ab = (s) => String(s).split(A).join('A').split(B).join('B');
const tenant = (x) => (x.estado === 'token' ? (jwtPayload(x.tokens.access_token).tenant_id || 'ninguno') : `${x.estado}:${x.error || ''}`);
function empresas(tok) {
  const r = http.get(`${REALM}/account/organizations`, { headers: { Authorization: `Bearer ${tok}`, Accept: 'application/json' } });
  return r.status === 200 ? r.json().map((o) => `${o.name}=${ab(o.alias)}`) : [`http ${r.status}`];
}

export default function () {
  const o = {};
  // Usuario de UNA empresa: tenant directo, sin selector
  const v = login('vend-a@a.test', PASS, 'openid');
  o.unaEmpresa_login = ab(tenant(v));
  o.unaEmpresa_empresas = empresas(v.tokens.access_token);
  o.unaEmpresa_pideOtraEmpresa = ab(tenant(reauth(v.jar, `openid organization:${B}`)));
  // Usuario de DOS empresas
  const m = login('multi@x.test', PASS, 'openid');
  o.dosEmpresas_login = ab(tenant(m));
  o.dosEmpresas_empresas = empresas(m.tokens.access_token);
  o.dosEmpresas_comodinAntesDeElegir = ab(tenant(reauth(m.jar, 'openid organization:*')));
  const elegirB = reauth(m.jar, `openid organization:${B}`);
  o.dosEmpresas_eligeB = ab(tenant(elegirB));
  o.dosEmpresas_eligeB_refresh = ab(tenant(refrescar(elegirB.tokens.refresh_token)));
  const otraB = reauth(m.jar, `openid organization:${B}`); // refresh token de B sin usar (la rotación impide reusar uno ya usado)
  const cambiaA = reauth(m.jar, `openid organization:${A}`);
  o.dosEmpresas_cambiaA = ab(tenant(cambiaA));
  o.dosEmpresas_cambiaA_refresh = ab(tenant(refrescar(cambiaA.tokens.refresh_token)));
  // Refresh token de B (sin usar) después de cambiar a A: ¿conviven ambos tenants en la misma sesión SSO? (p. ej. dos pestañas)
  o.dosEmpresas_refreshB_trasCambiarA = ab(tenant(refrescar(otraB.tokens.refresh_token)));
  // La sesión SSO recuerda la última empresa elegida (A): sin alias, el token sale con ella
  o.dosEmpresas_comodinTrasElegir = ab(tenant(reauth(m.jar, 'openid organization:*')));
  o.dosEmpresas_scopeOrganizationSinAlias = ab(tenant(reauth(m.jar, 'openid organization')));
  o.dosEmpresas_sinAliasTrasElegir = ab(tenant(reauth(m.jar, 'openid')));
  // Otra sesión (otro navegador): vuelve a no tener empresa hasta elegir
  o.dosEmpresas_otraSesion = ab(tenant(login('multi@x.test', PASS, 'openid')));
  console.log(JSON.stringify(o, null, 1));
  check(o, {
    'una empresa: tenant_id directo': (x) => x.unaEmpresa_login === 'A',
    'una empresa: Account API lista 1': (x) => x.unaEmpresa_empresas.length === 1,
    'no miembro: organization:<otra> denegado': (x) => x.unaEmpresa_pideOtraEmpresa.startsWith('error-oidc'),
    'dos empresas: login sin tenant_id': (x) => x.dosEmpresas_login === 'ninguno',
    'dos empresas: Account API lista 2 con nombre': (x) => x.dosEmpresas_empresas.length === 2,
    'elige B sin contraseña → tenant B; refresh conserva B': (x) => x.dosEmpresas_eligeB === 'B' && x.dosEmpresas_eligeB_refresh === 'B',
    'cambia a A sin contraseña → tenant A; refresh conserva A': (x) => x.dosEmpresas_cambiaA === 'A' && x.dosEmpresas_cambiaA_refresh === 'A',
    'antes de elegir: organization:* no emite tenant_id': (x) => x.dosEmpresas_comodinAntesDeElegir === 'ninguno',
    'tras elegir: sin alias → última empresa elegida (A)': (x) => x.dosEmpresas_comodinTrasElegir === 'A' && x.dosEmpresas_sinAliasTrasElegir === 'A',
    'B sigue válido en su propio refresh (dos pestañas)': (x) => x.dosEmpresas_refreshB_trasCambiarA === 'B',
    'otra sesión: sin empresa hasta elegir': (x) => x.dosEmpresas_otraSesion === 'ninguno',
  });
}
