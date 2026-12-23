// Generated from the Vue SFC layout: one component per file, no build step needed.


export default {
  name: 'SearchInput',
  props: { modelValue: { type: String, default: '' }, count: { type: Number, default: null } },
  emits: ['update:modelValue'],
  setup(props, { emit }) {


    return { emit }
  },
  template: `
  <div class="row align-items-center mb-2">
    <div class="col-sm"></div>
    <div class="col-sm-6">
      <div class="input-group">
        <input type="text" class="form-control" autocomplete="off" placeholder="Search..." :value="modelValue" @input="emit('update:modelValue', $event.target.value)" />
        <span class="input-group-text" :class="{ fa: count === null || !modelValue, 'fa-search': count === null || !modelValue }">
          <template v-if="count !== null && modelValue">{{ count }}</template>
        </span>
      </div>
    </div>
  </div>
  `,
}
