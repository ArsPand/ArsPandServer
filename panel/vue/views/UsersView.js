import { computed, onMounted, reactive, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import SearchInput from '../components/ui/SearchInput.js'
import AppModal from '../components/ui/AppModal.js'
import BaseButton from '../components/ui/BaseButton.js'
import SwitchToggle from '../components/ui/SwitchToggle.js'
import { api } from '../api.js'
import { useConfirm } from '../composables/useConfirm.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

export default {
  name: 'UsersView',
  components: { PageHeader, SearchInput, AppModal, BaseButton, SwitchToggle },
  setup() {
    const notify = useNotify()
    const { confirm } = useConfirm()
    const users = ref([])
    const radius = ref(false)
    const loaded = ref(false)
    const search = ref('')
    const open = ref(false)
    const saving = ref(false)
    const form = reactive({ oldName: '', name: '', password: '', enabled: true })

    const filtered = computed(() => {
      const q = search.value.trim().toLowerCase()
      return q ? users.value.filter((u) => u.name.toLowerCase().includes(q)) : users.value
    })

    async function load() {
      try {
        const data = await api.users()
        users.value = data.users
        radius.value = data.radius
        loaded.value = true
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    function edit(user) {
      Object.assign(form, { oldName: user?.name ?? '', name: user?.name ?? '', password: '', enabled: user?.enabled ?? true })
      open.value = true
    }

    async function save() {
      if (!form.name.trim()) return notify.error('The username is required.')
      if (!form.oldName && !form.password) return notify.error('The password is required.')
      saving.value = true
      try {
        await api.saveUser({ ...form, name: form.name.trim() })
        open.value = false
        await load()
        notify.success('The user was saved.')
      } catch (e) {
        notify.error(errorMessage(e))
      } finally {
        saving.value = false
      }
    }

    async function toggle(user, enabled) {
      try {
        await api.saveUser({ oldName: user.name, name: user.name, password: '', enabled })
        await load()
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    async function remove(user) {
      if (!(await confirm({ title: 'Delete user', message: `Delete "${user.name}"? Its tunnels are closed.`, confirmText: 'Delete', variant: 'danger' }))) return
      try {
        await api.deleteUser(user.name)
        await load()
        notify.success('The user was deleted.')
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    onMounted(load)
    return { users, radius, loaded, search, filtered, open, saving, form, edit, save, toggle, remove }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Users">
      <button class="btn btn-dark btn-sm fs-6" @click="edit()">+ Add user</button>
    </PageHeader>
    <div v-if="radius" class="alert alert-warning"><i class="fa fa-info-circle me-2"></i>RADIUS is on: these accounts are not used. Users are managed on the RADIUS server.</div>
    <SearchInput v-model="search" :count="filtered.length" />
    <div class="table-responsive">
      <table class="table table-hover">
        <thead><tr><th width="2%">#</th><th>Username</th><th>Online devices</th><th width="1%">On</th><th width="1%"></th><th width="1%"></th></tr></thead>
        <tbody>
          <tr v-for="(u, i) in filtered" :key="u.name" :class="{ 'text-muted': !u.enabled }">
            <td>{{ i + 1 }}</td>
            <td class="ltr">{{ u.name }}</td>
            <td>{{ u.devices }}</td>
            <td><SwitchToggle :model-value="u.enabled" @update:model-value="toggle(u, $event)" /></td>
            <td class="text-center"><a class="fa fa-lg fa-trash cursor-pointer" title="Delete" @click="remove(u)"></a></td>
            <td class="text-center"><a class="fa fa-lg fa-edit cursor-pointer" title="Edit" @click="edit(u)"></a></td>
          </tr>
          <tr v-if="loaded && !filtered.length"><td colspan="6" class="text-center text-muted py-4">{{ users.length ? 'Nothing found.' : 'No users yet: nobody can connect.' }}</td></tr>
        </tbody>
      </table>
    </div>
  </div></div>

  <AppModal v-model="open" :title="form.oldName ? 'Edit user' : 'Add a user'" static-backdrop>
    <form class="compact-form" autocomplete="off" @submit.prevent="save">
      <div class="form-group"><label>Username</label><input v-model="form.name" class="form-control ltr" maxlength="255" autocomplete="off" /></div>
      <div class="form-group"><label>Password</label><input v-model="form.password" type="password" class="form-control ltr" maxlength="255" autocomplete="new-password" :placeholder="form.oldName ? 'empty = unchanged' : ''" /></div>
      <div class="form-group"><label class="me-3">Enabled</label><SwitchToggle v-model="form.enabled" /></div>
      <button type="submit" hidden></button>
    </form>
    <template #footer="{ close }">
      <BaseButton variant="secondary" @click="close">Cancel</BaseButton>
      <BaseButton :loading="saving" @click="save">{{ form.oldName ? 'Save' : 'Add' }}</BaseButton>
    </template>
  </AppModal>
  `,
}
