// Cliente sv-orgctl (03-organizacion T9, R153): sesión platform-admin de orgctl por Device Authorization Grant (RFC 8628).
// Requiere semilla.js. Lo que hace un operador: orgctl pide el código, el operador abre la URL de verificación, inicia
// sesión (browser-sv: TOTP siempre para platform-admin) y orgctl canjea el device_code.
// Verifica: token con aud sisventas-api, azp sv-orgctl, roles [platform-admin] y sin tenant; sin TOTP no hay token;
// un usuario de empresa obtiene un token SIN platform-admin (orgctl lo rechaza); el cliente no admite otros grants.
// Uso: task k6 -- orgctl.js
import http from 'k6/http';
import {
  opcionesBase, verificar, BASE, OIDC, API_AUD, U, web, adminToken, prepararUsuario, jwtPayload, formAction, location, totp,
} from './lib.js';

export const options = opcionesBase;
const CLIENTE = 'sv-orgctl';
const GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

function pedirCodigo() {
  return web.post(`${OIDC}/auth/device`, { client_id: CLIENTE, scope: 'openid' });
}
function canjear(deviceCode) {
  return web.post(`${OIDC}/token`, { grant_type: GRANT, client_id: CLIENTE, device_code: deviceCode });
}

// El operador en el navegador: abre verification_uri_complete e inicia sesión (paso Organization si aplica,
// contraseña, TOTP). Devuelve { estado: 'ok' | 'config-otp' | 'error', secreto?, res? }.
function autorizar(url, email, pass, { configurarOtp = false, otpSecret = null } = {}) {
  const jar = new http.CookieJar();
  let res = web.get(url, { jar, redirects: 0 });
  let secreto = null;
  for (let i = 0; i < 12; i++) {
    const body = res.body || '';
    if (res.status === 302 || res.status === 303) {
      res = web.get(location(res), { jar, redirects: 0 });
      continue;
    }
    if (res.status !== 200) return { estado: 'error', res };
    if (body.includes('name="totpSecret"')) {
      if (!configurarOtp) return { estado: 'config-otp', res };
      secreto = res.html().find('input[name=totpSecret]').attr('value');
      res = web.post(formAction(res), { totp: totp(secreto), totpSecret: secreto, userLabel: 'prueba', mode: 'manual' },
        { jar, redirects: 0 });
    } else if (body.includes('id="otp"')) {
      if (!otpSecret) return { estado: 'otp', res };
      res = web.post(formAction(res), { otp: totp(otpSecret) }, { jar, redirects: 0 });
    } else if (body.includes('name="password"')) {
      const datos = { password: pass, credentialId: '' };
      if (body.includes('name="username"')) datos.username = email;
      res = web.post(formAction(res), datos, { jar, redirects: 0 });
    } else if (body.includes('name="username"')) {
      res = web.post(formAction(res), { username: email }, { jar, redirects: 0 });
    } else if (body.includes('name="device_user_code"')) {
      return { estado: 'error', res }; // con verification_uri_complete no debería pedir el código
    } else if (body.includes('name="accept"')) {
      // Device grant: KC muestra siempre la concesión (con consentRequired=false también); acción relativa
      const a = formAction(res);
      res = web.post(a.startsWith('/') ? `${BASE}${a}` : a, { accept: 'Yes' }, { jar, redirects: 0 });
    } else {
      return { estado: 'ok', secreto, res }; // página final del dispositivo
    }
  }
  return { estado: 'error', res };
}

export default function () {
  const t = adminToken();

  // Otros grants: denegados
  const pw = web.post(`${OIDC}/token`, { grant_type: 'password', client_id: CLIENTE, username: U.plataforma, password: 'x' });
  verificar('sv-orgctl: sin password grant', pw.status === 400 || pw.status === 401, `(${pw.status})`);
  const cc = web.post(`${OIDC}/token`, { grant_type: 'client_credentials', client_id: CLIENTE });
  verificar('sv-orgctl: sin client_credentials', cc.status === 400 || cc.status === 401, `(${cc.status})`);

  // platform-admin sin TOTP configurado: KC pide configurarlo y no emite token
  const { pass } = prepararUsuario(t, U.plataforma, { sinOtp: true });
  let dc = pedirCodigo();
  if (!verificar('device authorization → 200', dc.status === 200, `(${dc.status})`)) return;
  const d1 = dc.json();
  verificar('respuesta con device_code, user_code y verification_uri_complete',
    !!d1.device_code && !!d1.user_code && String(d1.verification_uri_complete || '').includes('/device'));
  const sin = autorizar(d1.verification_uri_complete, U.plataforma, pass);
  verificar('platform-admin sin TOTP → KC pide configurarlo', sin.estado === 'config-otp', sin.estado);
  const pend = canjear(d1.device_code).json('error');
  verificar('sin autorizar: authorization_pending', pend === 'authorization_pending', String(pend));

  // Con TOTP: token de platform-admin
  dc = pedirCodigo();
  const d2 = dc.json();
  const con = autorizar(d2.verification_uri_complete, U.plataforma, pass, { configurarOtp: true });
  verificar('platform-admin configura TOTP y autoriza el dispositivo', con.estado === 'ok', con.estado);
  const tr = canjear(d2.device_code);
  if (verificar('canje del device_code → token', tr.status === 200, `(${tr.status}${tr.status === 200 ? '' : ` ${tr.json('error')}`})`)) {
    const p = jwtPayload(tr.json('access_token'));
    verificar('token: aud sisventas-api, azp sv-orgctl', [].concat(p.aud || []).includes(API_AUD) && p.azp === CLIENTE,
      `${JSON.stringify(p.aud)} ${p.azp}`);
    verificar('token: roles [platform-admin], sin tenant', JSON.stringify(p.roles) === '["platform-admin"]' && !p.tenant,
      `${JSON.stringify(p.roles)} ${JSON.stringify(p.tenant)}`);
    verificar('token: vida corta (≤ 300 s)', p.exp - p.iat <= 300, `${p.exp - p.iat}`);
    const otra = canjear(d2.device_code);
    verificar('el device_code no se canjea dos veces', otra.status === 400, `(${otra.status})`);
  }

  // Usuario de empresa: token sin platform-admin (orgctl lo rechaza)
  const b = prepararUsuario(t, U.adminB, { sinOtp: true });
  const d3 = pedirCodigo().json();
  const emp = autorizar(d3.verification_uri_complete, U.adminB, b.pass);
  verificar('usuario de empresa autoriza el dispositivo', emp.estado === 'ok', emp.estado);
  const te = canjear(d3.device_code);
  if (te.status === 200) {
    const p = jwtPayload(te.json('access_token'));
    verificar('usuario de empresa: token sin roles de plataforma ni de empresa',
      !(p.roles || []).includes('platform-admin') && !p.tenant, `${JSON.stringify(p.roles)} ${JSON.stringify(p.tenant)}`);
  } else {
    verificar('usuario de empresa: sin token', te.status === 400, `(${te.status})`);
  }

  // Borra el OTP creado en esta prueba (las demás pruebas preparan al usuario de nuevo)
  prepararUsuario(t, U.plataforma, { sinOtp: true });
}
