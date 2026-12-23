// Generated from the Vue SFC layout: one component per file, no build step needed.


export default {
  name: 'SwitchToggle',
  props: { modelValue: Boolean },
  emits: ['update:modelValue'],
  setup(props, { emit }) {


    return { emit }
  },
  template: `
  <label class="switch" style="font-size: 0.65rem !important">
    <input type="checkbox" :checked="modelValue" @change="emit('update:modelValue', $event.target.checked)" />
    <span class="slider round"></span>
  </label>
  `,
}
