// Humo del IdP (02-identidad T3): discovery y JWKS por la URL pública, configuración del realm (design §2)
// y un login de punta a punta (identity-first + PKCE) con un usuario temporal.
// Uso: task identidad:k6 -- humo.js (plataforma)
import http from 'k6/http';
import {
  opcionesBase, verificar, web, REALM, OIDC, BASE, ADMIN_R, adminToken, hdr, crearUsuario, borrarUsuario, crearOrg, borrarOrg,
  login, iniciarAuth, formAction, jwtPayload, jwtHeader, nuevaPassword, rnd, texto,
} from './lib.js';

export const options = opcionesBase;

function discovery() {
  const r = http.get(`${REALM}/.well-known/openid-configuration`);
  verificar('discovery 200', r.status === 200, `(${r.status})`);
  const d = r.json();
  verificar('issuer = https://auth.<dominio>/realms/sisventas', d.issuer === REALM, d.issuer);
  verificar('endpoints públicos por HTTPS', [d.authorization_endpoint, d.token_endpoint, d.jwks_uri, d.end_session_endpoint]
    .every((u) => u && u.startsWith(`${BASE}/`)));
  verificar('PKCE S256 soportado', (d.code_challenge_methods_supported || []).includes('S256'));
  verificar('revocación de tokens publicada', !!d.revocation_endpoint);
  return d;
}

function jwks(uri) {
  const r = http.get(uri);
  verificar('JWKS 200', r.status === 200, `(${r.status})`);
  const ks = r.json('keys') || [];
  const firma = ks.filter((k) => k.use === 'sig');
  verificar('JWKS con clave de firma RS256 y kid', firma.some((k) => k.kty === 'RSA' && k.alg === 'RS256' && k.kid));
  verificar('JWKS sin claves simétricas ni privadas', ks.every((k) => k.kty !== 'oct' && !k.d && !k.k));
  return firma;
}

function configuracion(t) {
  const r = http.get(ADMIN_R, hdr(t)).json();
  const esperado = {
    loginWithEmailAllowed: true, registrationEmailAsUsername: true, duplicateEmailsAllowed: false,
    registrationAllowed: false, resetPasswordAllowed: true, verifyEmail: true,
    organizationsEnabled: true, adminPermissionsEnabled: true,
    internationalizationEnabled: true, defaultLocale: 'es',
    accessTokenLifespan: 600, ssoSessionIdleTimeout: 7200, ssoSessionMaxLifespan: 43200,
    revokeRefreshToken: true, refreshTokenMaxReuse: 0,
    bruteForceProtected: true, permanentLockout: false, failureFactor: 5, maxDeltaTimeSeconds: 900,
    otpPolicyType: 'totp', otpPolicyDigits: 6, otpPolicyPeriod: 30,
    browserFlow: 'browser-sv', eventsEnabled: true, adminEventsEnabled: true,
  };
  const dif = Object.keys(esperado).filter((k) => r[k] !== esperado[k]).map((k) => `${k}=${r[k]}`);
  verificar('realm: login, sesiones, fuerza bruta, OTP, idioma, flujo', dif.length === 0, dif.join(' '));
  verificar('realm: solo idioma es', JSON.stringify(r.supportedLocales) === '["es"]', JSON.stringify(r.supportedLocales));
  const pol = r.passwordPolicy || '';
  verificar('política de contraseña (IDN-NF6)', /length\(10\)/.test(pol) && /notEmail/.test(pol) && /passwordHistory\(3\)/.test(pol), pol);
  const smtp = r.smtpServer || {};
  verificar('SMTP configurado (local: Mailpit)', !!smtp.host && !!smtp.port && !!smtp.from, `${smtp.host}:${smtp.port}`);

  const perfil = http.get(`${ADMIN_R}/users/profile`, hdr(t)).json();
  for (const n of ['legacy_user_id', 'creado_por_op', 'mfa_requerido']) {
    const a = (perfil.attributes || []).find((x) => x.name === n);
    verificar(`perfil: ${n} declarado, solo admin`, !!a &&
      JSON.stringify(a.permissions.view) === '["admin"]' && JSON.stringify(a.permissions.edit) === '["admin"]');
  }

  const ex = http.get(`${ADMIN_R}/authentication/flows/browser-sv/executions`, hdr(t)).json();
  const prov = ex.map((e) => e.providerId || e.displayName);
  verificar('flujo: paso Organization', prov.includes('organization'));
  verificar('flujo: TOTP por rol (platform-admin) y por atributo (mfa_requerido)',
    prov.includes('conditional-user-role') && prov.includes('conditional-user-attribute'));
  const credOtp = ex.filter((e) => e.providerId === 'conditional-credential').length;
  verificar('flujo: conditional-credential en los 3 subflujos de TOTP', credOtp === 3, `(${credOtp})`);
  const roles = http.get(`${ADMIN_R}/roles`, hdr(t)).json().map((x) => x.name);
  verificar('rol de realm platform-admin', roles.includes('platform-admin'));
}

// Con al menos una organización en el realm (con ninguna, KC salta el paso Organization)
function paginaLogin() {
  const jar = new http.CookieJar();
  const { res } = iniciarAuth(jar);
  verificar('página de login 200', res.status === 200, `(${res.status})`);
  const b = res.body || '';
  verificar('login identity-first: primero solo el email (R55)', b.includes('name="username"') && !b.includes('name="password"'));
  verificar('página en español', /lang="es"/.test(b), texto(res).slice(0, 60));
  verificar('sin registro de autoservicio', !/registrations/.test(b));
  const r2 = web.post(formAction(res), { username: `nadie-${rnd(4)}@prueba.test` }, { jar, redirects: 0 });
  verificar('email desconocido: pide contraseña igual (no revela si existe)', r2.status === 200 && (r2.body || '').includes('name="password"'));
  verificar('enlace de recuperación de contraseña', /login-actions\/reset-credentials/.test(r2.body || ''));
}

export default function () {
  const d = discovery();
  const claves = jwks(d.jwks_uri);
  const t = adminToken();
  configuracion(t);

  const email = `prueba-humo-${rnd(4).toLowerCase()}@prueba.test`;
  const pass = nuevaPassword();
  const org = crearOrg(t);
  const id = crearUsuario(t, email, pass);
  try {
    paginaLogin();
    const l = login(email, pass);
    verificar('login PKCE de punta a punta (2 pasos)', l.estado === 'token' && l.dosPasos, l.res ? `(${l.res.status})` : '');
    if (l.estado === 'token') {
      const hdrTok = jwtHeader(l.tokens.access_token);
      const p = jwtPayload(l.tokens.access_token);
      verificar('token RS256 con kid del JWKS', hdrTok.alg === 'RS256' && claves.some((k) => k.kid === hdrTok.kid), hdrTok.alg);
      verificar('token: iss del realm', p.iss === REALM);
      verificar('token: access de 10 min (IDN-NF1)', p.exp - p.iat === 600, `(${p.exp - p.iat}s)`);
      verificar('refresh token emitido', !!l.tokens.refresh_token);
    }
    const mal = login(email, `${pass}x`);
    verificar('contraseña incorrecta → sin token', mal.estado !== 'token');
  } finally {
    borrarUsuario(t, id);
    borrarOrg(t, org);
  }
}
