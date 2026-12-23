import { reactive, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import BaseButton from '../components/ui/BaseButton.js'
import { api } from '../api.js'
import { auth, refreshMe } from '../store.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

export default {
  name: 'AccountView',
  components: { PageHeader, BaseButton },
  setup() {
    const notify = useNotify()
    const form = reactive({ username: auth.user?.username ?? '', current: '', password: '', again: '' })
    const saving = ref(false)

    async function save() {
      if (!form.username.trim()) return notify.error('The username is required.')
      if (!form.current) return notify.error('Enter the current password.')
      if (form.password !== form.again) return notify.error('The two new passwords differ.')
      saving.value = true
      try {
        await api.saveAccount({ username: form.username.trim(), current: form.current, password: form.password })
        Object.assign(form, { current: '', password: '', again: '' })
        await refreshMe()
        notify.success('The account was saved.')
      } catch (e) {
        notify.error(errorMessage(e))
      } finally {
        saving.value = false
      }
    }
    return { form, saving, save }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Account" />
    <p class="card-description">The login of this web panel. It is not a tunnel user.</p>
    <form class="compact-form col-12 col-md-6 col-xl-4 px-0" @submit.prevent="save">
      <div class="form-group"><label>Username</label><input v-model="form.username" class="form-control ltr" autocomplete="username" /></div>
      <div class="form-group"><label>Current password</label><input v-model="form.current" type="password" class="form-control ltr" autocomplete="current-password" /></div>
      <div class="form-group"><label>New password</label><input v-model="form.password" type="password" class="form-control ltr" placeholder="empty = unchanged" autocomplete="new-password" /></div>
      <div class="form-group"><label>New password again</label><input v-model="form.again" type="password" class="form-control ltr" autocomplete="new-password" /></div>
      <BaseButton type="submit" :loading="saving">Save</BaseButton>
    </form>
  </div></div>
  `,
}
