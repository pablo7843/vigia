// Trae la página cada 10 segundos y cambia el contenido solo si hay algo nuevo.
const aviso = document.getElementById('aviso');
let bien = new Date();

async function actualizar() {
  if (document.hidden) return;
  try {
    const respuesta = await fetch(location.href, { cache: 'no-store', signal: AbortSignal.timeout(8000) });
    // 404: el incidente se ha borrado. Es una respuesta válida y hay que enseñarla.
    if (!respuesta.ok && respuesta.status !== 404) throw new Error(respuesta.status);
    const pagina = new DOMParser().parseFromString(await respuesta.text(), 'text/html');
    bien = new Date();
    aviso.textContent = '';

    const viejo = document.getElementById('panel');
    const nuevo = pagina.getElementById('panel');
    // No le quita a nadie el texto que está copiando
    if (viejo.outerHTML === nuevo.outerHTML || !getSelection().isCollapsed) return;
    // Varios enlaces pueden ir al mismo sitio: cuenta también cuál de ellos es
    const foco = viejo.contains(document.activeElement) && document.activeElement.getAttribute('href');
    const iguales = (panel) => [...panel.querySelectorAll('a')].filter((a) => a.getAttribute('href') === foco);
    const cual = iguales(viejo).indexOf(document.activeElement);
    const titular = (panel) => panel.querySelector('h1').textContent;
    if (titular(viejo) !== titular(nuevo)) document.getElementById('cambio').textContent = titular(nuevo);
    viejo.replaceWith(nuevo);
    document.title = pagina.title;
    iguales(nuevo)[cual]?.focus({ preventScroll: true });
  } catch {
    // Un panel parado que parece en calma es peor que no tener panel
    const { lang } = document.documentElement;
    const hora = bien.toLocaleTimeString(lang === 'en' ? 'en-GB' : lang, { hour: '2-digit', minute: '2-digit' });
    aviso.textContent = lang === 'en'
      ? `Vigía has not answered since ${hora}. What you see may be out of date.`
      : `Vigía no contesta desde las ${hora}. Lo que ves puede estar anticuado.`;
  }
}

setInterval(actualizar, 10000);
document.addEventListener('visibilitychange', actualizar);
