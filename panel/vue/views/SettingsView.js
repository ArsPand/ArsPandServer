import { computed, onMounted, reactive, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import BaseButton from '../components/ui/BaseButton.js'
import SwitchToggle from '../components/ui/SwitchToggle.js'
import { api } from '../api.js'
import { useConfirm } from '../composables/useConfirm.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

// The form is built from what the server describes (GET api/settings); only what changed is sent.
export default {
  name: 'SettingsView',
  components: { PageHeader, BaseButton, SwitchToggle },
  setup() {
    const notify = useNotify()
    const { confirm } = useConfirm()
    const settings = ref([])
    const form = reactive({})
    const restartNeeded = ref(false)
    const saving = ref(false)
    const restarting = ref(false)
    const tab = ref('')
    let original = {}

    const groups = computed(() => [...new Set(settings.value.map((s) => s.group))])
    const fields = computed(() => settings.value.filter((s) => s.group === tab.value))

    const initial = (s) => {
      if (s.type === 'flag') return s.value === 'true'
      // users come as names (password: empty = unchanged), other lists as lines
      if (s.key === 'user') return s.value.map((name) => ({ name, password: '', existing: true }))
      if (s.type === 'list') return s.value.join('\n')
      return s.value
    }

    async function load() {
      try {
        const data = await api.settings()
        settings.value = data.settings
        restartNeeded.value = data.restartNeeded
        original = {}
        for (const s of data.settings) {
          form[s.key] = initial(s)
          original[s.key] = JSON.stringify(form[s.key])
        }
        if (!tab.value) tab.value = data.settings[0]?.group ?? ''
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    function changes() {
      const out = []
      for (const s of settings.value) {
        const value = form[s.key]
        if (s.locked || JSON.stringify(value) === original[s.key]) continue
        if (s.key === 'user') {
          out.push([s.key, ''])
          for (const u of value) if (u.name.trim()) out.push([s.key, `${u.name.trim()}:${u.password}`])
        } else if (s.type === 'list') {
          out.push([s.key, ''])
          for (const line of value.split('\n')) if (line.trim()) out.push([s.key, line.trim()])
        } else {
          out.push([s.key, String(value)])
        }
      }
      return out
    }

    async function save() {
      const list = changes()
      if (!list.length) return notify.info('Nothing changed.')
      saving.value = true
      try {
        await api.saveSettings(list)
        notify.success('Saved. Restart the server to use the new settings.')
        await load()
      } catch (e) {
        notify.error(errorMessage(e))
      } finally {
        saving.value = false
      }
    }

    async function restart() {
      if (!(await confirm({ title: 'Restart the server', message: 'Every tunnel is closed and the clients connect again. Restart now?', confirmText: 'Restart', variant: 'danger' }))) return
      try {
        await api.restart()
      } catch (e) {
        return notify.error(errorMessage(e))
      }
      restarting.value = true
      // the new process has no logins: the first 401 shows the login page
      const poll = async () => {
        try {
          await api.me()
        } catch (e) {
          if (e.status === 401) return
        }
        setTimeout(poll, 1500)
      }
      setTimeout(poll, 2500)
    }

    const password = reactive({ current: '', password: '', again: '' })
    async function changePassword() {
      if (password.password !== password.again) return notify.error('The two new passwords differ.')
      try {
        await api.changePassword(password.current, password.password)
        Object.assign(password, { current: '', password: '', again: '' })
        notify.success('The password was changed.')
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    onMounted(load)
    return { groups, fields, tab, form, restartNeeded, saving, restarting, save, restart, password, changePassword }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Settings">
      <BaseButton variant="outline-danger" class="btn-sm" :disabled="restarting" @click="restart"><i class="fa fa-refresh me-1"></i>Restart server</BaseButton>
    </PageHeader>
    <div v-if="restarting" class="alert alert-warning">The server is restarting...</div>
    <div v-else-if="restartNeeded" class="alert alert-warning"><i class="fa fa-warning me-2"></i>Saved settings are not in use yet: restart the server.</div>

    <ul class="nav nav-tabs app-tabs mb-3">
      <li v-for="g in groups" :key="g" class="nav-item"><a class="nav-link cursor-pointer" :class="{ active: tab === g }" @click="tab = g">{{ g }}</a></li>
    </ul>

    <form @submit.prevent="save" autocomplete="off">
      <div class="row">
        <div v-for="s in fields" :key="s.key" class="form-group col-12" :class="s.type === 'list' ? '' : 'col-md-6'">
          <label class="d-block">{{ s.label }} <span v-if="s.locked" class="badge badge-outline-warning" title="Set on the command line: change it there"><i class="fa fa-lock"></i> command line</span></label>
          <SwitchToggle v-if="s.type === 'flag'" v-model="form[s.key]" :class="{ 'pe-none opacity-50': s.locked }" />
          <template v-else-if="s.key === 'user'">
            <div v-for="(u, i) in form[s.key]" :key="i" class="input-group mb-2">
              <input v-model="u.name" class="form-control ltr" placeholder="username" :readonly="u.existing" :disabled="s.locked" />
              <input v-model="u.password" type="password" class="form-control ltr" :placeholder="u.existing ? 'unchanged' : 'password'" autocomplete="new-password" :disabled="s.locked" />
              <button type="button" class="btn btn-outline-danger" title="Remove" :disabled="s.locked" @click="form[s.key].splice(i, 1)"><i class="fa fa-trash"></i></button>
            </div>
            <button type="button" class="btn btn-outline-warning btn-sm" :disabled="s.locked" @click="form[s.key].push({ name: '', password: '', existing: false })"><i class="fa fa-plus me-1"></i>Add user</button>
          </template>
          <textarea v-else-if="s.type === 'list'" v-model="form[s.key]" class="form-control ltr" :disabled="s.locked"></textarea>
          <input v-else-if="s.type === 'secret'" v-model="form[s.key]" type="password" class="form-control ltr" :placeholder="s.set ? 'unchanged' : 'not set'" autocomplete="new-password" :disabled="s.locked" />
          <input v-else v-model="form[s.key]" :inputmode="s.type === 'number' ? 'numeric' : 'text'" class="form-control ltr" :disabled="s.locked" />
          <small v-if="s.help" class="form-text text-muted d-block">{{ s.help }}</small>
        </div>
      </div>
      <BaseButton type="submit" variant="outline-warning" :loading="saving">Save settings</BaseButton>
    </form>

    <template v-if="tab === 'Web panel'">
      <hr class="my-4" />
      <h5>Administrator password</h5>
      <form class="row" @submit.prevent="changePassword">
        <div class="form-group col-md-4"><input v-model="password.current" type="password" class="form-control" placeholder="current password" autocomplete="current-password" /></div>
        <div class="form-group col-md-4"><input v-model="password.password" type="password" class="form-control" placeholder="new password (8 or more)" autocomplete="new-password" /></div>
        <div class="form-group col-md-4"><input v-model="password.again" type="password" class="form-control" placeholder="new password again" autocomplete="new-password" /></div>
        <div class="col-12"><BaseButton type="submit" variant="outline-warning">Change password</BaseButton></div>
      </form>
    </template>
  </div></div>
  `,
}
