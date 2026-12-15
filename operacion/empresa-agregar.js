// Alta de una empresa en el IdP mientras no exista el superadmin ni `orgctl empresa crear` (03 T9): 02-identidad T8.
// Hace en Keycloak los mismos pasos que hará orgctl (03 design §6.1), sin la BD de Organización:
//   1. organización: alias = tenant_id (UUIDv7, R46; ADR-012), name = razón social, atributos ruc y mfa_obligatorio_admins;
//   2. grupo de organización rol-empresa-owner con el rol empresa-owner de sisventas-api (roles por empresa, R54);
//   3. dueño: usuario (username = email) + membresía + grupo; si es nuevo o aún no tiene contraseña, correo de invitación
//      (execute-actions-email: VERIFY_EMAIL, UPDATE_PASSWORD y CONFIGURE_TOTP si hay MFA). Nunca se fija una contraseña.
//   Con MFA (por defecto) el dueño queda con mfa_requerido=true (lo sincronizará Organización, R48).
// Idempotente: busca la organización por ruc (y por alias si se da SV_EMPRESA_ID) y el usuario por email; repetir no duplica.
// Uso: task empresa:agregar NOMBRE="Mi Empresa S.A.C." RUC=20123456789 DUENO=dueno@empresa.pe [ID=<uuid>] [MFA=false]
//      [DUENO_NOMBRE=... DUENO_APELLIDO=...]. Ver RUNBOOK.md §2.
import http from 'k6/http';
import crypto from 'k6/crypto';
import { opcionesBase, verificar, ADMIN_R, APP, adminToken, hdr, location } from '../pruebas/lib.js';

export const options = opcionesBase;

const E = (k) => (__ENV[k] || '').trim();
const NOMBRE = E('SV_EMPRESA_NOMBRE');
const RUC = E('SV_EMPRESA_RUC');
const DUENO = E('SV_EMPRESA_DUENO').toLowerCase();
const DUENO_NOMBRE = E('SV_EMPRESA_DUENO_NOMBRE');
const DUENO_APELLIDO = E('SV_EMPRESA_DUENO_APELLIDO');
const ID = E('SV_EMPRESA_ID').toLowerCase();
const MFA = E('SV_EMPRESA_MFA').toLowerCase() !== 'false';
const ROL = 'empresa-owner';
const GRUPO = `rol-${ROL}`;

const RE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RE_EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// UUIDv7 (RFC 9562): 48 bits de milisegundos Unix + versión 7 + variante 10 + aleatorio
function uuidv7() {
  const b = new Uint8Array(crypto.randomBytes(16));
  let ms = Date.now();
  for (let i = 5; i >= 0; i--) { b[i] = ms % 256; ms = Math.floor(ms / 256); }
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function falla(msg) {
  verificar('empresa:agregar', false, msg);
  throw new Error(msg);
}
function esperar(r, ok, que) {
  if (!ok.includes(r.status)) falla(`${que}: ${r.status} ${(r.body || '').slice(0, 200)}`);
  return r;
}
const primero = (attrs, k) => ((attrs || {})[k] || [])[0];

export default function () {
  // --- Entradas ---
  const errores = [];
  if (!NOMBRE) errores.push('falta NOMBRE (razón social)');
  if (!/^\d{11}$/.test(RUC)) errores.push('RUC debe tener 11 dígitos');
  if (!RE_EMAIL.test(DUENO)) errores.push('DUENO debe ser un email');
  if (ID && !RE_UUID.test(ID)) errores.push('ID debe ser un UUID (tenant_id)');
  if (errores.length) falla(errores.join('; '));

  const H = hdr(adminToken());
  const get = (p) => esperar(http.get(`${ADMIN_R}${p}`, H), [200], `GET ${p}`).json();

  // --- 1. Organización ---
  const orgs = get('/organizations?max=10000&briefRepresentation=false');
  const porRuc = orgs.filter((o) => primero(o.attributes, 'ruc') === RUC);
  const porAlias = ID ? orgs.find((o) => o.alias === ID) : null;
  if (porRuc.length > 1) falla(`hay ${porRuc.length} organizaciones con ruc ${RUC}: revisar en la consola`);
  if (porAlias && primero(porAlias.attributes, 'ruc') !== RUC) {
    falla(`la organización ${ID} ya existe con otro ruc (${primero(porAlias.attributes, 'ruc') || 'sin ruc'})`);
  }
  if (porRuc.length === 1 && ID && porRuc[0].alias !== ID) {
    falla(`el ruc ${RUC} ya es de la organización ${porRuc[0].alias} (el alias es inmutable)`);
  }
  const atributos = { ruc: [RUC], mfa_obligatorio_admins: [String(MFA)] };
  let org = porRuc[0];
  if (!org) {
    const alias = ID || uuidv7();
    const r = esperar(http.post(`${ADMIN_R}/organizations`,
      JSON.stringify({ alias, name: NOMBRE, enabled: true, attributes: atributos }), H), [201], 'crear organización');
    org = get(`/organizations/${location(r).split('/').pop()}`);
    verificar(`organización creada: tenant_id=${org.alias}`, true, `(${NOMBRE})`);
  } else {
    const attrs = Object.assign({}, org.attributes || {}, atributos); // conserva otros (p. ej. legacy_empresa_id, T7)
    if (org.name !== NOMBRE || JSON.stringify(org.attributes || {}) !== JSON.stringify(attrs) || !org.enabled) {
      esperar(http.put(`${ADMIN_R}/organizations/${org.id}`,
        JSON.stringify(Object.assign(org, { name: NOMBRE, enabled: true, attributes: attrs })), H), [204], 'actualizar organización');
      verificar(`organización actualizada: tenant_id=${org.alias}`, true, `(${NOMBRE})`);
    } else {
      verificar(`organización ya existía: tenant_id=${org.alias}`, true);
    }
  }
  const O = `${ADMIN_R}/organizations/${org.id}`;

  // --- 2. Grupo rol-empresa-owner con su rol ---
  const api = get('/clients?clientId=sisventas-api')[0].id;
  const rol = get(`/clients/${api}/roles/${ROL}`);
  const buscarGrupo = () => get(`/organizations/${org.id}/groups`).find((g) => g.name === GRUPO);
  let grupo = buscarGrupo();
  if (!grupo) {
    esperar(http.post(`${O}/groups`, JSON.stringify({ name: GRUPO }), H), [201], `crear grupo ${GRUPO}`);
    grupo = buscarGrupo();
  }
  const G = `${O}/groups/${grupo.id}`;
  esperar(http.post(`${G}/role-mappings/clients/${api}`, JSON.stringify([rol]), H), [204], `${GRUPO}: rol ${ROL}`);
  verificar(`grupo ${GRUPO} con el rol ${ROL}`, true);

  // --- 3. Dueño ---
  let u = get(`/users?exact=true&email=${encodeURIComponent(DUENO)}`)[0];
  const nuevo = !u;
  if (nuevo) {
    const repr = {
      username: DUENO, email: DUENO, firstName: DUENO_NOMBRE || undefined, lastName: DUENO_APELLIDO || undefined,
      enabled: true, emailVerified: false, attributes: MFA ? { mfa_requerido: ['true'] } : {},
    };
    const r = esperar(http.post(`${ADMIN_R}/users`, JSON.stringify(repr), H), [201], `crear usuario ${DUENO}`);
    u = get(`/users/${location(r).split('/').pop()}`);
    verificar(`dueño creado: ${DUENO}`, true, `(id ${u.id})`);
  } else {
    verificar(`dueño ya existía: ${DUENO}`, true, `(id ${u.id})`);
    if (MFA && primero(u.attributes, 'mfa_requerido') !== 'true') {
      // PUT con la representación completa: KC reemplaza el mapa de atributos
      const repr = Object.assign({}, u, { attributes: Object.assign({}, u.attributes || {}, { mfa_requerido: ['true'] }) });
      esperar(http.put(`${ADMIN_R}/users/${u.id}`, JSON.stringify(repr), H), [204], 'mfa_requerido');
    }
  }
  const miembros = get(`/organizations/${org.id}/members?max=10000`).map((m) => m.id);
  if (!miembros.includes(u.id)) esperar(http.post(`${O}/members`, JSON.stringify(u.id), H), [201], 'membresía');
  const enGrupo = get(`/organizations/${org.id}/groups/${grupo.id}/members?max=10000`).map((m) => m.id);
  if (!enGrupo.includes(u.id)) esperar(http.put(`${G}/members/${u.id}`, null, H), [204], `${GRUPO}: miembro`);
  verificar(`dueño miembro de ${org.alias} con ${GRUPO}`, true);

  // Invitación: solo si aún no tiene contraseña (nuevo, o el correo anterior no se usó). A un usuario existente con
  // contraseña no se le envía nada: entra con su cuenta y elige la empresa (H-IDN-10; 03 design §6.2, R58)
  const conPassword = get(`/users/${u.id}/credentials`).some((c) => c.type === 'password');
  if (!conPassword) {
    const acciones = ['VERIFY_EMAIL', 'UPDATE_PASSWORD'].concat(MFA ? ['CONFIGURE_TOTP'] : []);
    const q = `client_id=sisventas-spa&redirect_uri=${encodeURIComponent(`${APP}/`)}`;
    esperar(http.put(`${ADMIN_R}/users/${u.id}/execute-actions-email?${q}`, JSON.stringify(acciones), H), [204],
      'execute-actions-email (¿SMTP?)');
    verificar(`invitación enviada a ${DUENO}`, true, `(${acciones.join(', ')})`);
  } else {
    verificar(`sin invitación: ${DUENO} ya tiene contraseña`, true);
  }
  console.log(`EMPRESA tenant_id=${org.alias} org_id=${org.id} dueno_id=${u.id}`);
}
