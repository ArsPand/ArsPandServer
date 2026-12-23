// Generated from the Vue SFC layout: one component per file, no build step needed.


import { ref, watch, onMounted, nextTick } from '../../../res/vue.esm-browser.prod.js'

export default {
  name: 'AppTabs',
  props: {
  tabs: { type: Array, required: true }, // [{ key, label }]
  modelValue: { type: String, required: true },
},
  emits: ['update:modelValue'],
  setup(props, { emit }) {


    const bar = ref(null)
    // one row that scrolls sideways; the open tab is always brought into view
    const reveal = () => nextTick(() => {
      const el = bar.value && bar.value.querySelector('.nav-link.active')
      if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    })
    onMounted(reveal)
    watch(() => props.modelValue, reveal)
    return { emit, bar }
  },
  template: `
  <ul ref="bar" class="nav nav-tabs app-tabs" role="tablist">
    <li v-for="t in tabs" :key="t.key" class="nav-item" role="presentation">
      <a class="nav-link" :class="{ active: modelValue === t.key }" href="#" role="tab" @click.prevent="emit('update:modelValue', t.key)">{{ t.label }}</a>
    </li>
  </ul>
  <div class="pt-3"><slot /></div>
  `,
}
