import { computed, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import SearchInput from '../components/ui/SearchInput.js'
import { api } from '../api.js'
import { live } from '../store.js'
import { useConfirm } from '../composables/useConfirm.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'
import { useTableSort } from '../composables/useTableSort.js'
import { formatBytes, formatDuration } from '../utils/format.js'

export default {
  name: 'OnlineUsersView',
  components: { PageHeader, SearchInput },
  setup() {
    const notify = useNotify()
    const { confirm } = useConfirm()
    const search = ref('')

    const filtered = computed(() => {
      const q = search.value.trim().toLowerCase()
      return q ? live.sessions.filter((s) => `${s.username} ${s.device} ${s.address}`.toLowerCase().includes(q)) : live.sessions
    })
    const { sorted, toggle, icon } = useTableSort(filtered, {
      user: (s) => s.username.toLowerCase(),
      tunnels: (s) => s.tunnels,
      download: (s) => s.download,
      upload: (s) => s.upload,
      duration: (s) => s.duration,
    })

    async function disconnect(s) {
      if (!(await confirm({ title: 'Disconnect session', message: `Disconnect "${s.username}" (device ${s.device})?`, confirmText: 'Disconnect', variant: 'danger' }))) return
      try {
        await api.disconnect(s.id)
        notify.success(`Session of ${s.username} was disconnected.`)
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }
    return { live, search, filtered, sorted, toggle, icon, disconnect, formatBytes, formatDuration }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Online Users"><span class="text-muted small">{{ live.sessions.length }} session(s)</span></PageHeader>
    <SearchInput v-model="search" :count="filtered.length" />
    <div class="table-responsive">
      <table class="table table-hover">
        <thead>
          <tr>
            <th width="2%">#</th>
            <th width="2%"></th>
            <th class="sortable" @click="toggle('user')">User<i class="fa" :class="icon('user')"></i></th>
            <th>Device ID</th>
            <th>Address</th>
            <th class="sortable" @click="toggle('tunnels')">Tunnels<i class="fa" :class="icon('tunnels')"></i></th>
            <th class="sortable" @click="toggle('download')">Download<i class="fa" :class="icon('download')"></i></th>
            <th class="sortable" @click="toggle('upload')">Upload<i class="fa" :class="icon('upload')"></i></th>
            <th class="sortable" @click="toggle('duration')">Connected<i class="fa" :class="icon('duration')"></i></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(s, i) in sorted" :key="s.id">
            <td>{{ i + 1 }}</td>
            <td class="text-center"><a class="fa fa-lg fa-close cursor-pointer" title="Disconnect" @click="disconnect(s)"></a></td>
            <td :class="{ 'text-muted': s.lingering }" :title="s.lingering ? 'No tunnel now: waiting for a reconnect' : ''">{{ s.username }}</td>
            <td class="ltr">{{ s.device }}</td>
            <td class="ltr">{{ s.address }}</td>
            <td>{{ s.tunnels }}</td>
            <td>{{ formatBytes(s.download) }}</td>
            <td>{{ formatBytes(s.upload) }}</td>
            <td>{{ formatDuration(s.duration) }}</td>
          </tr>
          <tr v-if="!sorted.length"><td colspan="9" class="text-center text-muted py-4">No online users.</td></tr>
        </tbody>
      </table>
    </div>
  </div></div>
  `,
}
