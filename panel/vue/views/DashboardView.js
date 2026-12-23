import { computed } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import { live } from '../store.js'
import { formatBytes, formatDuration } from '../utils/format.js'

export default {
  name: 'DashboardView',
  components: { PageHeader },
  setup() {
    const o = computed(() => live.overview)
    const number = (n) => Number(n).toLocaleString('en-US')
    const sum = (key) => live.sessions.reduce((total, s) => total + s[key], 0)

    const summary = computed(() => o.value && [
      { label: 'Online users', value: number(o.value.users) },
      { label: 'Sessions', value: number(live.sessions.length) },
      { label: 'Tunnels', value: number(o.value.tunnels) },
      { label: 'Download', value: formatBytes(sum('download')) },
      { label: 'Upload', value: formatBytes(sum('upload')) },
    ])

    const groups = computed(() => {
      if (!o.value) return []
      const list = [
        { title: 'Server', icon: 'fa-server', rows: [
          ['Uptime', formatDuration(o.value.uptime)],
          ['Authentication', o.value.authentication],
          ['Tunnels accepted', number(o.value.totalTunnels)],
          ['Handshakes rejected', number(o.value.rejectedHandshakes)],
          ['Logins refused', number(o.value.refusedLogins)],
        ] },
        { title: 'Traffic', icon: 'fa-exchange', rows: [
          ['Open streams', `${number(o.value.streams)} (${number(o.value.totalStreams)} total)`],
          ['TCP connections', number(o.value.targets)],
          ['UDP streams', number(o.value.udpStreams)],
          ['UDP bytes', `↓ ${formatBytes(o.value.udpBytesDown)} · ↑ ${formatBytes(o.value.udpBytesUp)}`],
          ['UDP datagrams dropped', number(o.value.udpDropped)],
        ] },
      ]
      const r = o.value.radius
      if (r) {
        list.push({ title: 'RADIUS', icon: 'fa-key', rows: [
          ['Access requests', number(r.accessRequests)],
          ['Accepted / rejected', `${number(r.accepted)} / ${number(r.rejected)}`],
          ['No answer', number(r.noAnswer)],
          ['Accounting sent / failed', `${number(r.accountingSent)} / ${number(r.accountingFailed)}`],
          ['Accounting queued / dropped', `${number(r.accountingQueued)} / ${number(r.accountingDropped)}`],
          ['Disconnect / CoA requests', `${number(r.disconnects)} / ${number(r.coaRequests)}`],
        ] })
      }
      return list
    })
    return { summary, groups }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Dashboard" />
    <div v-if="!summary" class="text-center text-muted py-5">Loading statistics...</div>
    <template v-else>
      <div class="row g-3 mb-3">
        <div v-for="s in summary" :key="s.label" class="col-6 col-md-4 col-xl">
          <div class="card"><div class="card-body text-center">
            <p class="text-muted mb-1">{{ s.label }}</p>
            <h3 class="summary-num mb-0">{{ s.value }}</h3>
          </div></div>
        </div>
      </div>
      <div class="row g-3">
        <div v-for="g in groups" :key="g.title" class="col-12 col-lg">
          <div class="card h-100"><div class="card-body">
            <h5 class="mb-3"><i class="fa me-2 text-warning" :class="g.icon"></i>{{ g.title }}</h5>
            <table class="table table-borderless mb-0">
              <tbody>
                <tr v-for="row in g.rows" :key="row[0]"><td class="text-muted ps-0">{{ row[0] }}</td><td class="text-end pe-0 text-wrap">{{ row[1] }}</td></tr>
              </tbody>
            </table>
          </div></div>
        </div>
      </div>
    </template>
  </div></div>
  `,
}
