// Generated from the Vue SFC layout: one component per file, no build step needed.


export default {
  name: 'PageHeader',
  props: { title: { type: String, required: true } },
  setup(props, { emit }) {


    return {  }
  },
  template: `
  <div class="page-header" style="min-height: 50px">
    <h4 class="page-title">{{ title }}</h4>
    <div class="d-flex gap-2 align-items-center"><slot /></div>
  </div>
  `,
}
