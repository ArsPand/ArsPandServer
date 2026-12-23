import SettingsForm from '../components/SettingsForm.js'

export default {
  name: 'PanelView',
  components: { SettingsForm },
  template: `
  <SettingsForm page="panel" title="Web Panel">
    <template #intro>
      <p class="card-description">Where this panel answers. After the restart the page opens the new address by itself. If you lock yourself out, run <code>ArsPandServer --panel-info</code> on the server.</p>
    </template>
  </SettingsForm>
  `,
}
