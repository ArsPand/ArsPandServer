import { reactive } from '../res/vue.esm-browser.prod.js'

// Tiny hash router: #/dashboard, #/online, ...
export const pages = [
  { name: 'dashboard', label: 'Dashboard', icon: 'fa-dashboard' },
  { name: 'online', label: 'Online Users', icon: 'fa-eye' },
  { name: 'tunnels', label: 'Tunnels', icon: 'fa-shield' },
  { name: 'users', label: 'Users', icon: 'fa-user' },
  { name: 'radius', label: 'RADIUS', icon: 'fa-key' },
  { name: 'settings', label: 'Settings', icon: 'fa-gear' },
  { name: 'panel', label: 'Web Panel', icon: 'fa-desktop' },
  { name: 'account', label: 'Account', icon: 'fa-id-card' },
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
