import { computed, onMounted, reactive, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from './ui/PageHeader.js'
import BaseButton from './ui/BaseButton.js'
import SwitchToggle from './ui/SwitchToggle.js'
import HelpTip from './ui/HelpTip.js'
import { api } from '../api.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'
import { useRestart } from '../composables/useRestart.js'

// The settings of one page ("settings", "radius" or "panel"), built from what GET api/settings describes and
// shown as one box per group. Only what changed is sent.
export default {
  name: 'SettingsForm',
  components: { PageHeader, BaseButton, SwitchToggle, HelpTip },
  props: { page: { type: String, required: true }, title: { type: String, required: true } },
  setup(props) {
    const notify = useNotify()
    const { restarting, restart } = useRestart()
    const settings = ref([])
    const form = reactive({})
    const restartNeeded = ref(false)
    const saving = ref(false)
    const loaded = ref(false)
    let original = {}

    const groups = computed(() => {
      const out = []
      for (const s of settings.value) {
        let group = out.find((g) => g.name === s.group)
        if (!group) out.push((group = { name: s.group, flags: [], fields: [] }))
        ;(s.type === 'flag' ? group.flags : group.fields).push(s)
      }
      return out
    })

    async function load() {
      try {
        const data = await api.settings()
        settings.value = data.settings.filter((s) => s.page === props.page)
        restartNeeded.value = data.restartNeeded
        original = {}
        for (const s of settings.value) {
          form[s.key] = s.type === 'flag' ? s.value === 'true' : s.value
          original[s.key] = String(form[s.key])
        }
        loaded.value = true
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    async function save() {
      const changed = {}
      for (const s of settings.value) {
        if (String(form[s.key]) !== original[s.key]) changed[s.key] = String(form[s.key])
      }
      if (!Object.keys(changed).length) return notify.info('Nothing changed.')
      saving.value = true
      try {
        await api.saveSettings(changed)
        notify.success('Saved. Restart the server to use the new settings.')
        await load()
      } catch (e) {
        notify.error(errorMessage(e))
      } finally {
        saving.value = false
      }
    }

    // makes a self-signed certificate on the server and puts its files into the two fields
    async function makeCertificate() {
      try {
        const made = await api.makeCertificate(location.hostname)
        form['panel-tls-cert'] = made.certFile
        form['panel-tls-key'] = made.keyFile
        notify.success(`A self-signed certificate for ${made.name} was made. Save to use it.`)
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    onMounted(load)
    return { groups, form, loaded, restartNeeded, saving, restarting, restart, save, makeCertificate }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader :title="title">
      <button type="button" class="btn btn-dark btn-sm fs-6" :disabled="restarting" @click="restart"><i class="fa fa-refresh me-1"></i>Restart server</button>
    </PageHeader>
    <slot name="intro" />
    <div v-if="restarting" class="alert alert-warning">The server is restarting...</div>
    <div v-else-if="restartNeeded" class="alert alert-warning"><i class="fa fa-warning me-2"></i>Saved settings are not in use yet: restart the server.</div>
    <div v-if="!loaded" class="text-center text-muted py-5">Loading...</div>

    <form v-else class="compact-form" autocomplete="off" @submit.prevent="save">
      <div class="row">
        <div v-for="g in groups" :key="g.name" class="col-12 col-xl-6">
          <div class="section-box">
            <h5 class="section-title">{{ g.name }}</h5>
            <div v-for="s in g.flags" :key="s.key" class="d-flex justify-content-between align-items-center gap-3 mb-2">
              <span>{{ s.label }}<HelpTip v-if="s.help" :text="s.help" /></span>
              <SwitchToggle v-model="form[s.key]" />
            </div>
            <div class="row">
              <div v-for="s in g.fields" :key="s.key" class="form-group col-12" :class="{ 'col-md-6': s.type === 'number' }">
                <label>{{ s.label }}<HelpTip v-if="s.help" :text="s.help" /></label>
                <input v-if="s.type === 'secret'" v-model="form[s.key]" type="password" class="form-control ltr" :placeholder="s.set ? 'unchanged' : 'not set'" autocomplete="new-password" />
                <input v-else v-model="form[s.key]" :type="s.type === 'number' ? 'number' : 'text'" class="form-control ltr" />
              </div>
            </div>
            <button v-if="page === 'panel' && g.name === 'HTTPS'" type="button" class="btn btn-dark btn-sm" @click="makeCertificate"><i class="fa fa-certificate me-1"></i>Generate certificate</button>
          </div>
        </div>
      </div>
      <BaseButton type="submit" :loading="saving">Save</BaseButton>
    </form>
  </div></div>
  `,
}
