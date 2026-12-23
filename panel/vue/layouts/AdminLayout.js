import { computed, onBeforeUnmount, onMounted, ref, watch } from '../../res/vue.esm-browser.prod.js'
import { pages, route } from '../router.js'
import { auth, live, logout } from '../store.js'
import BackToTop from '../components/ui/BackToTop.js'
import DashboardView from '../views/DashboardView.js'
import OnlineUsersView from '../views/OnlineUsersView.js'
import SettingsView from '../views/SettingsView.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

const views = { dashboard: DashboardView, online: OnlineUsersView, settings: SettingsView }

export default {
  name: 'AdminLayout',
  components: { BackToTop },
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

    async function signOut() {
      try {
        await logout()
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }
    return { pages, route, view, auth, live, sidebarOpen, signOut }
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
          <div class="navbar-nav navbar-nav-right flex-row align-items-center">
            <span class="badge me-3" :class="live.connected ? 'badge-outline-success' : 'badge-outline-danger'">{{ live.connected ? 'Live' : 'Offline' }}</span>
            <span class="me-3 d-none d-sm-inline"><i class="fa fa-user-circle me-1"></i>{{ auth.user?.username }}</span>
            <a class="nav-link cursor-pointer" title="Log out" @click.prevent="signOut"><i class="fa fa-lg fa-sign-out text-danger"></i></a>
          </div>
          <button class="navbar-toggler navbar-toggler-right d-lg-none align-self-center" type="button" aria-label="Menu" @click="sidebarOpen = !sidebarOpen">
            <span class="fa fa-bars"></span>
          </button>
        </div>
      </nav>

      <div class="main-panel">
        <div class="content-wrapper">
          <component :is="view" />
        </div>
        <footer class="footer">
          <div class="d-sm-flex justify-content-center justify-content-sm-between">
            <span class="text-muted d-block text-center text-sm-start d-sm-inline-block">ArsPandServer</span>
          </div>
        </footer>
      </div>
    </div>
    <BackToTop />
  </div>
  `,
}
