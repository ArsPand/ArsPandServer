import { ref } from '../../res/vue.esm-browser.prod.js'
import { api } from '../api.js'
import { useConfirm } from './useConfirm.js'
import { useNotify, errorMessage } from './useNotify.js'

export const restarting = ref(false)

// Restarts the server and brings the page to where the panel is afterwards (its port or path may have changed).
export function useRestart() {
  const { confirm } = useConfirm()
  const notify = useNotify()

  async function restart() {
    const ok = await confirm({
      title: 'Restart the server',
      message: 'Every tunnel is closed and the clients connect again. Restart now?',
      confirmText: 'Restart',
      variant: 'danger',
    })
    if (!ok) return
    let next
    try {
      next = await api.restart()
    } catch (e) {
      return notify.error(errorMessage(e))
    }
    restarting.value = true
    const target = `${next.tls ? 'https' : 'http'}://${location.hostname}:${next.port}${next.path}`
    // another origin cannot be asked whether it is up: the new address is opened after the server had time to start
    setTimeout(() => {
      if (target !== location.origin + location.pathname) location.href = target
      else location.reload() // the same address: the page has to be loaded again
    }, 4000)
  }
  return { restarting, restart }
}
