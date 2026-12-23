// Generated from the Vue SFC layout: one component per file, no build step needed.


export default {
  name: 'BaseButton',
  props: {
  variant: { type: String, default: 'primary' },
  loading: Boolean,
  disabled: Boolean,
  type: { type: String, default: 'button' },
},
  setup(props, { emit }) {


    return {  }
  },
  template: `
  <button :type="type" class="btn" :class="['btn-' + variant, { 'btn-loading': loading }]" :disabled="disabled || loading">
    <slot />
  </button>
  `,
}
