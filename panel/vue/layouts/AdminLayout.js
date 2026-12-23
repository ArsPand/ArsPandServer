import { computed, onBeforeUnmount, onMounted, ref, watch } from '../../res/vue.esm-browser.prod.js'
import { pages, route } from '../router.js'
import { auth, live, logout } from '../store.js'
import BackToTop from '../components/ui/BackToTop.js'
import DropdownMenu from '../components/ui/DropdownMenu.js'
import DashboardView from '../views/DashboardView.js'
import OnlineUsersView from '../views/OnlineUsersView.js'
import TunnelsView from '../views/TunnelsView.js'
import UsersView from '../views/UsersView.js'
import RadiusView from '../views/RadiusView.js'
import SettingsView from '../views/SettingsView.js'
import PanelView from '../views/PanelView.js'
import AccountView from '../views/AccountView.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

const views = {
  dashboard: DashboardView, online: OnlineUsersView, tunnels: TunnelsView, users: UsersView,
  radius: RadiusView, settings: SettingsView, panel: PanelView, account: AccountView,
}

export default {
  name: 'AdminLayout',
  components: { BackToTop, DropdownMenu },
  setup() {
    const notify = useNotify()
    const sidebarOpen = ref(false)
    const view = computed(() => views[route.name])
    watch(() => route.name, () => (sidebarOpen.value = false))

    // a click anywhere except the menu itself (or its toggle button) closes the sidebar
    function onDocClick(e) {
      if (sidebarOpen.value && !e.target.closest('#sidebar') && !e.target.closest('.navbar-toggler')) sidebarOpen.value = false
    }
    onMounted(() => document.addEventListener('click', onDocClick))
    onBeforeUnmount(() => document.removeEventListener('click', onDocClick))

    const go = (name) => (location.hash = '#/' + name)
    async function signOut() {
      try {
        await logout()
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }
    return { pages, route, view, auth, live, sidebarOpen, go, signOut }
  },
  template: `
  <div class="container-scroller">
    <nav id="sidebar" class="sidebar sidebar-offcanvas" :class="{ active: sidebarOpen }">
      <div class="sidebar-brand-wrapper d-none d-lg-flex align-items-center justify-content-center fixed-top">
        <a class="navbar-brand brand-logo-mini" href="#/dashboard">ArsPand</a>
      </div>
      <ul class="nav">
        <li class="nav-item nav-category"><span class="nav-link">Sections</span></li>
        <li v-for="item in pages" :key="item.name" class="nav-item menu-items" :class="{ active: route.name === item.name }">
          <a class="nav-link" :href="'#/' + item.name">
            <span class="menu-icon"><i class="fa fa-lg" :class="item.icon"></i></span>
            <span class="menu-title">{{ item.label }}</span>
          </a>
        </li>
      </ul>
    </nav>

    <div class="container-fluid page-body-wrapper">
      <nav class="navbar p-0 fixed-top d-flex flex-row">
        <div class="navbar-brand-wrapper d-flex d-lg-none align-items-center justify-content-center">
          <a class="navbar-brand brand-logo-mini" href="#/dashboard">ArsPand</a>
        </div>
        <div class="navbar-menu-wrapper flex-grow d-flex align-items-stretch">
          <ul class="navbar-nav w-100"><li class="nav-item w-100"></li></ul>
          <div class="navbar-nav navbar-nav-right">
            <div class="nav-item dropdown">
              <DropdownMenu :relative="false" menu-class="navbar-dropdown">
                <template #trigger="{ toggle }">
                  <a class="nav-link cursor-pointer" @click.prevent="toggle">
                    <div class="navbar-profile">
                      <i class="fa fa-user-circle fa-3" aria-hidden="true"></i>
                      <p class="mb-0 d-none d-sm-block navbar-profile-name">{{ auth.user?.username }}</p>
                    </div>
                  </a>
                </template>
                <h6 class="p-2 mb-2 header text-center">{{ auth.user?.username }}</h6>
                <div class="dropdown-divider"></div>
                <li>
                  <div class="dropdown-item preview-item dropdown-item-list cursor-pointer" @click="go('account')">
                    <span class="fa fa-lg fa-cog"></span><div class="mx-3"><span class="main-text">Account</span></div>
                  </div>
                </li>
                <li>
                  <div class="dropdown-item preview-item dropdown-item-list cursor-pointer" @click="signOut">
                    <span class="fa fa-lg fa-sign-out text-danger"></span><div class="mx-3"><span class="main-text">Log Out</span></div>
                  </div>
                </li>
              </DropdownMenu>
            </div>
          </div>
          <button class="navbar-toggler navbar-toggler-right d-lg-none align-self-center" type="button" aria-label="Menu" @click="sidebarOpen = !sidebarOpen">
            <span class="fa fa-bars"></span>
          </button>
        </div>
      </nav>

      <div class="main-panel">
        <div class="content-wrapper">
          <div v-if="!live.connected && live.overview" class="alert alert-danger">The connection to the server is lost. Retrying...</div>
          <div v-if="auth.user?.defaultPassword && route.name !== 'account'" class="alert alert-warning d-flex justify-content-between align-items-center flex-wrap gap-2" role="alert">
            <span><i class="fa fa-warning me-2"></i>You are still using the default password. Please change it.</span>
            <a class="btn btn-warning btn-sm" href="#/account">Change password</a>
          </div>
          <component :is="view" :key="route.name" />
        </div>
        <footer class="footer">
          <span class="text-muted d-block text-center text-sm-start">ArsPandServer {{ auth.user?.version }}</span>
        </footer>
      </div>
    </div>
    <BackToTop />
  </div>
  `,
}
