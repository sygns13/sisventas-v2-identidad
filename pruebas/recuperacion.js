// Recuperación de contraseña de punta a punta con Mailpit (H-IDN-05) + política de contraseña (IDN-NF6).
// Usuario y organización temporales; se borran al final. Uso: task identidad:k6 -- recuperacion.js (plataforma)
import http from 'k6/http';
import {
  opcionesBase, verificar, web, BASE, REDIRECT, adminToken, crearUsuario, borrarUsuario, crearOrg, borrarOrg,
  iniciarAuth, canjearCodigo, formAction, location, texto, login, nuevaPassword, rnd,
  borrarCorreos, esperarCorreo, contarCorreos,
} from './lib.js';

export const options = opcionesBase;

// Desde el inicio del login hasta el envío del formulario "¿Has olvidado tu contraseña?". Devuelve el aviso mostrado
function pedirRecuperacion(email) {
  const jar = new http.CookieJar();
  const { res, verifier } = iniciarAuth(jar);
  const pwd = web.post(formAction(res), { username: email }, { jar, redirects: 0 });
  const m = /href="([^"]*login-actions\/reset-credentials[^"]*)"/.exec(pwd.body || '');
  if (!m) return { ok: false };
  const form = web.get(BASE + m[1].replace(/&amp;/g, '&'), { jar });
  if (!(form.body || '').includes('name="username"')) return { ok: false };
  const r = web.post(formAction(form), { username: email }, { jar });
  const aviso = r.html().find('.pf-v5-c-alert__title, .alert, [class*="alert"]').first().text().replace(/\s+/g, ' ').trim();
  return { ok: r.status === 200, aviso: aviso || texto(r).slice(0, 200), jar, verifier };
}

function enlaceDelCorreo(msg) {
  const cuerpo = `${msg.Text || ''} ${msg.HTML || ''}`;
  const m = /(https:\/\/[^\s"'<>]*login-actions\/action-token\?[^\s"'<>]+)/.exec(cuerpo);
  return m ? m[1].replace(/&amp;/g, '&') : null;
}

function enviarPassword(jar, form, pass) {
  return web.post(formAction(form), { 'password-new': pass, 'password-confirm': pass }, { jar, redirects: 0 });
}

export default function () {
  const t = adminToken();
  const email = `prueba-rec-${rnd(4).toLowerCase().replace(/[^a-z0-9]/g, 'x')}@prueba.test`;
  const inexistente = `prueba-nadie-${rnd(4).toLowerCase().replace(/[^a-z0-9]/g, 'x')}@prueba.test`;
  const pass1 = nuevaPassword();
  const pass2 = nuevaPassword();
  const org = crearOrg(t); // activa el paso Organization (login en dos pasos, como en producción)
  const id = crearUsuario(t, email, pass1);
  borrarCorreos(email);
  borrarCorreos(inexistente);
  try {
    // 1. Pedido para un email existente y para uno inexistente: misma respuesta (no revela si existe)
    const a = pedirRecuperacion(email);
    verificar('formulario de recuperación enviado', a.ok, a.aviso);
    const b = pedirRecuperacion(inexistente);
    verificar('email inexistente: mismo aviso que uno existente (H-IDN-05)', b.ok && a.aviso === b.aviso && a.aviso.length > 0);

    // 2. Correo en Mailpit con enlace de un solo uso
    const msg = esperarCorreo(email);
    verificar('correo de recuperación recibido en Mailpit', !!msg, msg ? msg.Subject : '');
    verificar('email inexistente: no se envía correo', contarCorreos(inexistente) === 0);
    if (!msg) return;
    const enlace = enlaceDelCorreo(msg);
    verificar('el correo trae el enlace action-token (https://auth.<dominio>)', !!enlace && enlace.startsWith(`${BASE}/`));
    verificar('correo en español', /contraseña/i.test(`${msg.Subject} ${msg.Text}`), msg.Subject);
    if (!enlace) return;

    // 3. Abrir el enlace (misma sesión del navegador) → formulario de contraseña nueva
    let form = web.get(enlace, { jar: a.jar });
    if (!(form.body || '').includes('password-new')) {
      // KC puede mostrar primero "Haz clic aquí para continuar"
      const sig = /href="([^"]*action-token[^"]*)"/.exec(form.body || '');
      if (sig) form = web.get(sig[1].replace(/&amp;/g, '&').replace(/^\//, `${BASE}/`), { jar: a.jar });
    }
    verificar('enlace → formulario de contraseña nueva', (form.body || '').includes('password-new'), `(${form.status})`);

    // 4. Política: muy corta → rechazo; igual a la actual (historial) → rechazo
    let r = enviarPassword(a.jar, form, 'Corta1!');
    verificar('política: menos de 10 caracteres → rechazo', r.status === 200 && (r.body || '').includes('password-new'));
    form = r;
    r = enviarPassword(a.jar, form, pass1);
    verificar('política: historial (igual a la actual) → rechazo', r.status === 200 && (r.body || '').includes('password-new'));
    form = r;
    r = enviarPassword(a.jar, form, email);
    verificar('política: igual al email → rechazo', r.status === 200 && (r.body || '').includes('password-new'));
    form = r;

    // 5. Contraseña válida → vuelve a la app con code
    r = enviarPassword(a.jar, form, pass2);
    const loc = location(r) || '';
    verificar('contraseña nueva aceptada → redirect a la app', r.status === 302 && loc.startsWith(REDIRECT), `(${r.status})`);
    const tk = canjearCodigo(loc, a.verifier);
    verificar('sesión iniciada tras la recuperación (token)', tk.estado === 'token');

    // 6. Enlace de un solo uso
    const reuso = web.get(enlace, { jar: new http.CookieJar() });
    verificar('enlace reutilizado → no permite cambiar la contraseña', !(reuso.body || '').includes('password-new'), `(${reuso.status})`);

    // 7. Login con la contraseña vieja falla; con la nueva funciona
    verificar('login con la contraseña anterior → rechazo', login(email, pass1).estado !== 'token');
    verificar('login con la contraseña nueva → token', login(email, pass2).estado === 'token');
  } finally {
    borrarUsuario(t, id);
    borrarOrg(t, org);
    borrarCorreos(email);
  }
}
