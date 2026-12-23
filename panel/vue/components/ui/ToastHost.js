import { toasts, dismiss } from '../../composables/useNotify.js'

export default {
  name: 'ToastHost',
  setup() {
    const icon = { success: 'fa-check-circle', error: 'fa-times-circle', info: 'fa-info-circle', warning: 'fa-exclamation-triangle' }
    const onClick = (t) => {
      dismiss(t.id)
      if (t.onClick) t.onClick()
    }
    return { toasts, dismiss, icon, onClick }
  },
  template: `
    <div class="toast-host" aria-live="polite">
      <transition-group name="toast">
        <div v-for="t in toasts" :key="t.id" class="toast-item" :class="'toast-' + t.type" role="status" @click="onClick(t)">
          <i class="fa me-2" :class="icon[t.type]"></i><span>{{ t.message }}</span>
        </div>
      </transition-group>
    </div>
  `,
}
