import { createApp } from '../res/vue.esm-browser.prod.js'
import { auth, load } from './store.js'
import AdminLayout from './layouts/AdminLayout.js'
import LoginView from './views/LoginView.js'
import ConfirmHost from './components/ui/ConfirmHost.js'
import ToastHost from './components/ui/ToastHost.js'
import { hideLoadingScreen } from './utils/loading.js'

const App = {
  components: { AdminLayout, LoginView, ConfirmHost, ToastHost },
  setup: () => ({ auth }),
  template: '<LoginView v-if="!auth.user" /><AdminLayout v-else /><ConfirmHost /><ToastHost />',
}

;(async function () {
  await load()
  createApp(App).mount('#app')
  hideLoadingScreen()
})()
