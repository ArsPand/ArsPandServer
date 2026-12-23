import { computed, onMounted, reactive, ref } from '../../res/vue.esm-browser.prod.js'
import PageHeader from '../components/ui/PageHeader.js'
import AppModal from '../components/ui/AppModal.js'
import BaseButton from '../components/ui/BaseButton.js'
import SwitchToggle from '../components/ui/SwitchToggle.js'
import HelpTip from '../components/ui/HelpTip.js'
import { api } from '../api.js'
import { live } from '../store.js'
import { useConfirm } from '../composables/useConfirm.js'
import { useNotify, errorMessage } from '../composables/useNotify.js'

const MAX_RESPONSE = 8192

export default {
  name: 'TunnelsView',
  components: { PageHeader, AppModal, BaseButton, SwitchToggle, HelpTip },
  setup() {
    const notify = useNotify()
    const { confirm } = useConfirm()
    const tunnels = ref([])
    const loaded = ref(false)
    const open = ref(false)
    const saving = ref(false)
    const box = ref(null)
    let defaultResponse = ''
    let current = null // the tunnel that is edited
    const form = reactive({ id: 0, name: '', enabled: true, address: '0.0.0.0', port: 8080, tls: false, certFile: '', keyFile: '', format: 'text', response: '' })

    // what the server says right now wins over what was loaded
    const rows = computed(() => tunnels.value.map((t) => ({ ...t, ...(live.tunnels[t.id] || {}) })))

    async function load() {
      try {
        const data = await api.tunnels()
        tunnels.value = data.tunnels
        defaultResponse = data.defaultResponse
        loaded.value = true
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    function edit(t) {
      current = t || null
      const text = t ? t.responseText : defaultResponse
      const binary = text.includes('\\x')
      Object.assign(form, {
        id: t?.id ?? 0,
        name: t?.name ?? '',
        enabled: t?.enabled ?? true,
        address: t?.address ?? '0.0.0.0',
        port: t?.port ?? 8080,
        tls: t?.tls ?? false,
        certFile: t?.certFile ?? '',
        keyFile: t?.keyFile ?? '',
        format: binary ? 'hex' : 'text',
        response: binary ? t.responseHex : text,
      })
      open.value = true
    }

    // only the display changes. Bytes that were changed here cannot be converted without the server, so the box is kept
    function setFormat(format) {
      if (form.format === format) return
      const text = current ? current.responseText : defaultResponse
      if (current && form.response === (form.format === 'text' ? current.responseText : current.responseHex)) {
        form.response = format === 'text' ? current.responseText : current.responseHex
      } else if (format === 'hex') {
        const bytes = new TextEncoder().encode(form.response.replace(/\[crlf\]/g, '\r\n').replace(/\r?\n/g, '\r\n'))
        form.response = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(' ')
      } else {
        const digits = form.response.replace(/0x|[\s:,-]/gi, '')
        if (!digits) {
          form.response = ''
        } else if (/^([0-9a-f]{2})+$/i.test(digits)) {
          const bytes = Uint8Array.from(digits.match(/../g), (h) => parseInt(h, 16))
          let out = ''
          for (const b of bytes) {
            if (b === 92) out += '\\\\'
            else if (b === 13) out += '\\r'
            else if (b === 10) out += '\\n'
            else if (b === 9) out += '\\t'
            else if (b < 32 || b > 126) out += '\\x' + b.toString(16).padStart(2, '0')
            else out += String.fromCharCode(b)
          }
          form.response = out.replace(/\\r\\n/g, '[crlf]')
        } else {
          form.response = text
        }
      }
      form.format = format
    }

    function insert(token) {
      const el = box.value
      const start = el ? el.selectionStart : form.response.length
      const end = el ? el.selectionEnd : form.response.length
      form.response = form.response.slice(0, start) + token + form.response.slice(end)
    }
    const restoreDefault = () => Object.assign(form, { format: 'text', response: defaultResponse })

    async function makeCertificate() {
      try {
        const made = await api.makeCertificate(location.hostname)
        Object.assign(form, { certFile: made.certFile, keyFile: made.keyFile })
        notify.success(`A self-signed certificate for ${made.name} was made.`)
      } catch (e) {
        notify.error(errorMessage(e))
      }
    }

    async function apply(action, done) {
      try {
        const result = await action()
        if (result.warning) notify.warning(`Saved, but the tunnel cannot listen: ${result.warning}`)
        else if (done) notify.success(done)
        await load()
        return true
      } catch (e) {
        notify.error(errorMessage(e))
        await load()
        return false
      }
    }

    async function save() {
      if (!form.name.trim()) return notify.error('The name is required.')
      saving.value = true
      const { format, ...fields } = form
      const ok = await apply(() => api.saveTunnel({ ...fields, name: form.name.trim(), address: form.address.trim(), responseFormat: format }), 'The tunnel was saved.')
      saving.value = false
      if (ok) open.value = false
    }

    const toggle = (t, enabled) => apply(() => api.enableTunnel(t.id, enabled))

    async function remove(t) {
      if (!(await confirm({ title: 'Delete tunnel', message: `Delete "${t.name}"? Its connections are closed.`, confirmText: 'Delete', variant: 'danger' }))) return
      await apply(() => api.deleteTunnel(t.id), 'The tunnel was deleted.')
    }

    onMounted(load)
    return { rows, loaded, open, saving, form, box, edit, setFormat, insert, restoreDefault, makeCertificate, save, toggle, remove, MAX_RESPONSE }
  },
  template: `
  <div class="card"><div class="card-body">
    <PageHeader title="Tunnels">
      <button class="btn btn-dark btn-sm fs-6" @click="edit()">+ Add tunnel</button>
    </PageHeader>
    <p class="card-description">The ports the clients connect to. Changes are used at once, without a restart.</p>
    <div class="table-responsive">
      <table class="table table-hover">
        <thead><tr><th>Name</th><th>Listens on</th><th>Protocol</th><th>State</th><th>Connections</th><th>Answer</th><th width="1%">On</th><th width="1%"></th><th width="1%"></th></tr></thead>
        <tbody>
          <tr v-for="t in rows" :key="t.id" :class="{ 'text-muted': !t.enabled }">
            <td>{{ t.name }}</td>
            <td class="ltr">{{ t.address }}:{{ t.port }}</td>
            <td><span class="badge bg-secondary">{{ t.tls ? 'TLS' : 'TCP' }}</span></td>
            <td>
              <span v-if="t.listening" class="badge badge-outline-success">Listening</span>
              <span v-else-if="!t.enabled" class="badge badge-outline-secondary">Off</span>
              <template v-else><span class="badge badge-outline-danger">Error</span><small class="d-block text-danger">{{ t.error }}</small></template>
            </td>
            <td>{{ t.connections }}</td>
            <td>{{ t.responseSize }} B</td>
            <td><SwitchToggle :model-value="t.enabled" @update:model-value="toggle(t, $event)" /></td>
            <td class="text-center"><a class="fa fa-lg fa-trash cursor-pointer" title="Delete" @click="remove(t)"></a></td>
            <td class="text-center"><a class="fa fa-lg fa-edit cursor-pointer" title="Edit" @click="edit(t)"></a></td>
          </tr>
          <tr v-if="loaded && !rows.length"><td colspan="9" class="text-center text-muted py-4">No tunnels: clients cannot connect.</td></tr>
        </tbody>
      </table>
    </div>
  </div></div>

  <AppModal v-model="open" :title="form.id ? 'Edit tunnel' : 'Add a tunnel'" size="wide" static-backdrop>
    <form class="compact-form" autocomplete="off" @submit.prevent="save">
      <div class="row">
        <div class="col-8 form-group"><label>Name</label><input v-model="form.name" class="form-control" maxlength="64" /></div>
        <div class="col-4 form-group"><label>Enabled</label><div><SwitchToggle v-model="form.enabled" /></div></div>
      </div>
      <div class="row">
        <div class="col-8 form-group"><label>Listen address<HelpTip text="0.0.0.0 = every IPv4 address of the server, :: = IPv6." /></label><input v-model="form.address" class="form-control ltr" /></div>
        <div class="col-4 form-group"><label>Port</label><input v-model.number="form.port" type="number" min="1" max="65535" class="form-control" /></div>
      </div>
      <div class="d-flex align-items-center gap-3 mb-2"><span>TLS</span><SwitchToggle v-model="form.tls" /></div>
      <div v-if="form.tls" class="section-box">
        <div class="form-group"><label>Certificate file<HelpTip text="PEM file on the server. Both empty: the server makes a temporary self-signed certificate at every start." /></label><input v-model="form.certFile" class="form-control ltr" /></div>
        <div class="form-group"><label>Private key file</label><input v-model="form.keyFile" class="form-control ltr" /></div>
        <button type="button" class="btn btn-dark btn-sm" @click="makeCertificate"><i class="fa fa-certificate me-1"></i>Generate certificate</button>
      </div>
      <div class="form-group">
        <label>Handshake answer<HelpTip>What the server sends back to the first packet of a client. It can be any bytes; the client does not check them.
[crlf] is a line break (CR LF). [ws-accept] becomes the Sec-WebSocket-Accept value of the received request (the line is left out when the request has no key). [random=a,b] becomes a to b random letters and digits, new for every connection. Any byte can be written as \\xHH; the Hex mode takes pairs of hexadecimal digits.</HelpTip></label>
        <div class="d-flex flex-wrap gap-1 mb-1">
          <button type="button" class="btn btn-sm" :class="form.format === 'text' ? 'btn-primary' : 'btn-dark'" @click="setFormat('text')">Text</button>
          <button type="button" class="btn btn-sm" :class="form.format === 'hex' ? 'btn-primary' : 'btn-dark'" @click="setFormat('hex')">Hex (binary)</button>
          <template v-if="form.format === 'text'">
            <button type="button" class="btn btn-sm btn-dark ms-2" @click="insert('[crlf]')">[crlf]</button>
            <button type="button" class="btn btn-sm btn-dark" @click="insert('[ws-accept]')">[ws-accept]</button>
            <button type="button" class="btn btn-sm btn-dark" @click="insert('[random=8,16]')">[random]</button>
          </template>
          <button type="button" class="btn btn-sm btn-dark ms-auto" title="The WebSocket answer" @click="restoreDefault">Default</button>
        </div>
        <textarea ref="box" v-model="form.response" rows="6" class="form-control ltr mono" spellcheck="false"></textarea>
        <small class="text-muted">At most {{ MAX_RESPONSE }} bytes.</small>
      </div>
      <button type="submit" hidden></button>
    </form>
    <template #footer="{ close }">
      <BaseButton variant="secondary" @click="close">Cancel</BaseButton>
      <BaseButton :loading="saving" @click="save">{{ form.id ? 'Save' : 'Add' }}</BaseButton>
    </template>
  </AppModal>
  `,
}
