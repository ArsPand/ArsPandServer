import { reactive } from '../../res/vue.esm-browser.prod.js'

// Toast notifications (replaces toastr / Notyf). <ToastHost /> renders the list.
export const toasts = reactive([])
let nextId = 1

function push(type, message, ms = 5000, onClick = null) {
  const id = nextId++
  toasts.push({ id, type, message: String(message), onClick })
  setTimeout(() => dismiss(id), ms)
}
export function dismiss(id) {
  const i = toasts.findIndex((t) => t.id === id)
  if (i >= 0) toasts.splice(i, 1)
}

export const notify = {
  success: (m) => push('success', m),
  error: (m) => push('error', m, 8000),
  // info(message, { ms, onClick }): onClick makes the whole toast an action
  info: (m, opt = {}) => push('info', m, opt.ms, opt.onClick),
  warning: (m) => push('warning', m, 7000),
}
export const useNotify = () => notify
export const errorMessage = (err) => (err && err.message) || 'Unexpected error.'
