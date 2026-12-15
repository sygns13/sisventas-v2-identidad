// MFA de empresa (02-identidad T4; H-IDN-09, R48). Requiere semilla.js.
// admin-a (empresa-admin de A, mfa_requerido=true) no obtiene token sin TOTP: ni sin configurarlo ni sin el código.
// Con TOTP obtiene su token de A. Control: admin-b (mfa_requerido sin poner) entra sin TOTP.
// Uso: task k6 -- mfa.js
import { sleep } from 'k6';
import {
  opcionesBase, verificar, TENANT_A, U, adminToken, prepararUsuario, login, jwtPayload, leerTenant,
} from './lib.js';

export const options = opcionesBase;

export default function () {
  const t = adminToken();
  const { pass } = prepararUsuario(t, U.adminA, { sinOtp: true });

  const sinConfigurar = login(U.adminA, pass);
  verificar('empresa-admin con MFA activo y sin TOTP configurado → KC pide configurarlo, sin token',
    sinConfigurar.estado === 'config-otp', sinConfigurar.estado);

  const configura = login(U.adminA, pass, { configurarOtp: true });
  verificar('configura TOTP → token', configura.estado === 'token' && !!configura.secreto, configura.estado);

  const sinCodigo = login(U.adminA, pass);
  verificar('TOTP configurado, sin código → se detiene en el paso OTP, sin token', sinCodigo.estado === 'otp', sinCodigo.estado);

  if (configura.secreto) {
    // KC no acepta dos veces el mismo código: esperar al siguiente periodo de 30 s
    sleep(30 - ((Date.now() / 1000) % 30) + 1);
    const conCodigo = login(U.adminA, pass, { otpSecret: configura.secreto });
    verificar('con el código TOTP → token', conCodigo.estado === 'token', conCodigo.estado);
    if (conCodigo.estado === 'token') {
      const tn = leerTenant(jwtPayload(conCodigo.tokens.access_token));
      verificar('token de A con roles [empresa-admin]', tn.tenantId === TENANT_A &&
        JSON.stringify(tn.rolesEmpresa) === '["empresa-admin"]', `${tn.tenantId} ${JSON.stringify(tn.rolesEmpresa)}`);
    }
  }

  const b = prepararUsuario(t, U.adminB, { sinOtp: true });
  const lb = login(U.adminB, b.pass);
  verificar('control: empresa-admin sin mfa_requerido entra sin TOTP', lb.estado === 'token', lb.estado);
}
