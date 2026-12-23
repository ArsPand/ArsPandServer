// Hides #loadingScreen (in index.html) once the page is really ready:
// the Vue app is mounted, window "load" fired (CSS, images, scripts) and the web fonts finished loading.
// Same fade as the old jQuery fadeOut() (400 ms).
export function hideLoadingScreen() {
  const loaded = document.readyState === 'complete' ? Promise.resolve() : new Promise((r) => window.addEventListener('load', r, { once: true }))
  const fonts = document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()
  // never keep the screen forever if a font/image hangs
  const timeout = new Promise((r) => setTimeout(r, 15000))

  Promise.race([Promise.all([loaded, fonts]), timeout]).then(() => {
    const el = document.getElementById('loadingScreen')
    if (!el) return
    el.style.transition = 'opacity .4s'
    el.style.opacity = '0'
    setTimeout(() => el.remove(), 400)
  })
}
