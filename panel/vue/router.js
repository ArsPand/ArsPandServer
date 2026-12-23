import { reactive } from '../res/vue.esm-browser.prod.js'

// Tiny hash router: #/dashboard, #/online, #/settings
export const pages = [
  { name: 'dashboard', label: 'Dashboard', icon: 'fa-dashboard' },
  { name: 'online', label: 'Online Users', icon: 'fa-eye' },
  { name: 'settings', label: 'Settings', icon: 'fa-gear' },
]
export const route = reactive({ name: 'dashboard' })

function resolve() {
  const name = location.hash.replace(/^#\/?/, '')
  const page = pages.find((p) => p.name === name) || pages[0]
  route.name = page.name
  document.title = page.label + ' · ArsPandServer'
}
window.addEventListener('hashchange', resolve)
resolve()
