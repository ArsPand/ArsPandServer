import { reactive } from '../../res/vue.esm-browser.prod.js'

const state = reactive({
  open: false,
  title: 'Confirm',
  message: '',
  confirmText: 'Yes',
  cancelText: 'Cancel',
  variant: 'primary',
  resolve: null,
})

function settle(value) {
  const resolve = state.resolve
  state.resolve = null
  state.open = false
  if (resolve) resolve(value)
}

/**
 * Promise based confirm dialog (replaces bootstrap.showConfirm):
 *   if (await confirm({ title: 'Delete', message: '...', variant: 'danger' })) { ... }
 * The dialog itself is rendered once by <ConfirmHost /> in App.vue.
 */
export function useConfirm() {
  function confirm(options = {}) {
    if (state.resolve) settle(false)
    return new Promise((resolve) => {
      Object.assign(state, {
        title: 'Confirm',
        message: '',
        confirmText: 'Yes',
        cancelText: 'Cancel',
        variant: 'primary',
        ...options,
        open: true,
        resolve,
      })
    })
  }
  return { confirm }
}

export function useConfirmState() {
  return { state, answer: settle }
}
