// Generated from the Vue SFC layout: one component per file, no build step needed.
import { computed, onBeforeUnmount, onMounted, watch } from '../../../res/vue.esm-browser.prod.js'

// Shared by all instances: <body> keeps `modal-open` while at least one modal is shown.
let openModals = 0

export default {
  name: 'AppModal',
  props: {
  modelValue: { type: Boolean, default: false },
  title: { type: String, default: '' },
  size: { type: String, default: 'md' }, // sm | md | lg
  staticBackdrop: { type: Boolean, default: false },
},
  emits: ['update:modelValue', 'closed'],
  setup(props, { emit }) {
  let counted = false
  const dialogClass = computed(() => ({ 'modal-sm': props.size === 'sm', 'modal-lg': props.size === 'lg', 'modal-wide': props.size === 'wide' }))

  function close() {
    emit('update:modelValue', false)
  }
  function onBackdrop() {
    if (!props.staticBackdrop) close()
  }
  function onKey(e) {
    if (e.key === 'Escape' && props.modelValue && !props.staticBackdrop) close()
  }
  function syncBody(open) {
    if (open && !counted) {
      counted = true
      openModals++
    } else if (!open && counted) {
      counted = false
      openModals--
    }
    document.body.classList.toggle('modal-open', openModals > 0)
  }

  watch(() => props.modelValue, syncBody, { immediate: true })
  onMounted(() => document.addEventListener('keydown', onKey))
  onBeforeUnmount(() => {
    document.removeEventListener('keydown', onKey)
    syncBody(false)
  })

    return { emit, counted, dialogClass, close, onBackdrop, onKey, syncBody }
  },
  template: `
  <Teleport to="body">
    <Transition name="app-modal" :duration="300" @after-leave="emit('closed')">
      <div v-if="modelValue" class="app-modal-root">
        <div class="modal-backdrop show"></div>
        <div class="modal d-block" tabindex="-1" role="dialog" aria-modal="true" @mousedown.self="onBackdrop">
          <div class="modal-dialog modal-dialog-centered" :class="dialogClass">
            <div class="modal-content">
              <div class="modal-header">
                <h5 class="modal-title header">{{ title }}</h5>
                <button type="button" class="btn-close" aria-label="Close" @click="close"></button>
              </div>
              <div class="modal-body"><slot /></div>
              <div v-if="$slots.footer" class="modal-footer"><slot name="footer" :close="close" /></div>
            </div>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
  `,
}
