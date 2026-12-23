import SettingsForm from '../components/SettingsForm.js'

export default {
  name: 'RadiusView',
  components: { SettingsForm },
  template: `
  <SettingsForm page="radius" title="RADIUS">
    <template #intro>
      <p class="card-description">With RADIUS on, logins are checked by the RADIUS server and usage is reported to it; the accounts of the Users page are then not used. With RADIUS off, only the accounts of the Users page can connect.</p>
    </template>
  </SettingsForm>
  `,
}
