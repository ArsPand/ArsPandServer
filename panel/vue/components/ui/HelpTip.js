import { onBeforeUnmount, ref } from '../../../res/vue.esm-browser.prod.js'

// A small "?" icon; a click opens a popup with the explanation (a click anywhere else or a scroll closes it).
// Usage: <HelpTip text="..." /> or <HelpTip>html-free text with {{ interpolation }}</HelpTip>
export default {
  name: 'HelpTip',
  props: { text: { type: String, default: '' } },
  setup() {
    const open = ref(false)
    const btn = ref(null)
    const pos = ref({})
    const close = () => {
      open.value = false
      document.removeEventListener('click', close)
      document.removeEventListener('scroll', close, true)
    }
    const toggle = () => {
      if (open.value) return close()
      const r = btn.value.getBoundingClientRect()
      const width = Math.min(340, window.innerWidth - 24)
      const left = Math.min(Math.max(12, r.left - 8), window.innerWidth - width - 12)
      pos.value = { top: r.bottom + 6 + 'px', left: left + 'px', width: width + 'px' }
      open.value = true
      document.addEventListener('click', close)
      document.addEventListener('scroll', close, true)
    }
    onBeforeUnmount(close)
    return { open, btn, pos, toggle }
  },
  template: `
  <span class="help-tip">
    <a ref="btn" class="fa fa-question-circle cursor-pointer" role="button" tabindex="0" title="Help" @click.stop.prevent="toggle" @keydown.enter.prevent="toggle"></a>
    <div v-if="open" class="help-pop" :style="pos" @click.stop><slot>{{ text }}</slot></div>
  </span>`,
}
