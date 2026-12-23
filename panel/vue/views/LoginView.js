import { reactive, ref } from '../../res/vue.esm-browser.prod.js'
import BaseButton from '../components/ui/BaseButton.js'
import { login } from '../store.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

export default {
  name: 'LoginView',
  components: { BaseButton },
  setup() {
    const notify = useNotify()
    const form = reactive({ username: '', password: '' })
    const loading = ref(false)

    async function submit() {
      if (!form.username.trim() || !form.password) return notify.error('Enter your username and password.')
      loading.value = true
      try {
        await login(form.username.trim(), form.password)
      } catch (e) {
        notify.error(errorMessage(e))
      } finally {
        loading.value = false
      }
    }
    return { form, loading, submit }
  },
  template: `
    <div class="container-fluid page-body-wrapper">
      <div class="container-login">
        <div class="card-center">
          <div class="card-login" id="loginForm" style="max-width: 380px">
            <form @submit.prevent="submit">
              <div class="card-header page-header btn-group-vertical">
                <h4 class="page-title mb-1">ArsPandServer</h4>
              </div>
              <div class="card-body">
                <div class="form-group mb-4">
                  <div class="input-group">
                    <div class="input-group-prepend"><span class="input-group-text fa fa-user"></span></div>
                    <input v-model="form.username" type="text" class="form-control" placeholder="username" autocomplete="username" />
                  </div>
                </div>
                <div class="form-group">
                  <div class="input-group">
                    <div class="input-group-prepend"><span class="input-group-text fa fa-lock"></span></div>
                    <input v-model="form.password" type="password" class="form-control" placeholder="password" autocomplete="current-password" />
                  </div>
                </div>
              </div>
              <div class="card-footer card" style="border: 0px">
                <BaseButton type="submit" variant="outline-warning" :loading="loading" class="btn-lg">Log in</BaseButton>
              </div>
            </form>
          </div>
        </div>
      </div>
    </div>
  `,
}
