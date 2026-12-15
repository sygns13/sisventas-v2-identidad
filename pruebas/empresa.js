// Verifica `task empresa:agregar` (02-identidad T8, operacion/empresa-agregar.js). La corre antes scripts/pruebas.ps1 con
// los datos de abajo (dos veces: idempotencia). Comprueba la organización (alias UUIDv7 = tenant_id, name, ruc), el grupo
// rol-empresa-owner, la invitación en Mailpit y que el dueño, con contraseña y TOTP, recibe el token de su empresa con
// [empresa-owner]. Al final borra la organización, el usuario y sus correos (repetible). Uso: ver scripts/pruebas.ps1
import http from 'k6/http';
import {
  opcionesBase, verificar, ADMIN_R, adminToken, hdr, prepararUsuario, login, jwtPayload, leerTenant, esperarCorreo,
  borrarCorreos, borrarUsuario, borrarOrg,
} from './lib.js';

export const options = opcionesBase;

// Mismos valores que pasa scripts/pruebas.ps1 a `task empresa:agregar` (sintéticos, dominio .test)
export const RUC = '20999999990';
export const NOMBRE = 'Empresa Runbook T8 S.A.C.';
export const DUENO = 'dueno@empresa-t8.test';

const RE_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export default function () {
  const t = adminToken();
  const H = hdr(t);
  const orgs = http.get(`${ADMIN_R}/organizations?max=10000&briefRepresentation=false`, H).json()
    .filter((o) => ((o.attributes || {}).ruc || [])[0] === RUC);
  verificar('una sola organización con el ruc (idempotente)', orgs.length === 1, `(${orgs.length})`);
  const org = orgs[0];
  if (!org) return;
  const u = http.get(`${ADMIN_R}/users?exact=true&email=${encodeURIComponent(DUENO)}`, H).json()[0];
  try {
    verificar('alias = tenant_id UUIDv7, name = razón social, mfa_obligatorio_admins=true',
      RE_V7.test(org.alias) && org.name === NOMBRE && org.attributes.mfa_obligatorio_admins[0] === 'true',
      `${org.alias} ${org.name}`);
    const grupos = http.get(`${ADMIN_R}/organizations/${org.id}/groups`, H).json();
    verificar('grupos de la organización: solo rol-empresa-owner', JSON.stringify(grupos.map((g) => g.name)) === '["rol-empresa-owner"]',
      JSON.stringify(grupos.map((g) => g.name)));
    verificar('dueño creado sin contraseña, mfa_requerido=true', !!u && (u.attributes.mfa_requerido || [])[0] === 'true');
    if (!u) return;

    const correo = esperarCorreo(DUENO);
    const cuerpo = correo ? `${correo.Text || ''} ${correo.HTML || ''}` : '';
    verificar('invitación en Mailpit con enlace de acciones', /login-actions\/action-token\?key=/.test(cuerpo),
      correo ? correo.Subject : '(sin correo)');

    // La invitación no se recorre aquí (el mecanismo de action token lo cubre recuperacion.js): se hace lo que haría el
    // enlace (email verificado) y el admin pone una contraseña
    const full = http.get(`${ADMIN_R}/users/${u.id}`, H).json();
    http.put(`${ADMIN_R}/users/${u.id}`, JSON.stringify(Object.assign(full, { emailVerified: true })), H);
    const { pass } = prepararUsuario(t, DUENO, { sinOtp: true });
    const r = login(DUENO, pass, { configurarOtp: true });
    verificar('dueño: login con TOTP obligatorio → token', r.estado === 'token' && !!r.secreto, r.estado);
    if (r.estado === 'token') {
      const tn = leerTenant(jwtPayload(r.tokens.access_token));
      verificar('token de su empresa con roles [empresa-owner]', tn.tenantId === org.alias &&
        JSON.stringify(tn.rolesEmpresa) === '["empresa-owner"]', `${tn.tenantId} ${JSON.stringify(tn.rolesEmpresa)}`);
    }
  } finally {
    borrarUsuario(t, u && u.id);
    borrarOrg(t, org.id);
    borrarCorreos(DUENO);
  }
}
