// Who is signed in, and the live state of the server (the WebSocket api/live, once a second).
import { reactive } from '../res/vue.esm-browser.prod.js'
import { api, setUnauthorizedHandler } from './api.js'

export const auth = reactive({ user: null })
export const live = reactive({ connected: false, overview: null, tunnels: {}, sessions: [] })

let socket = null
let retry = 0

function connect() {
  const url = new URL('api/live', location.href)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  url.hash = ''
  socket = new WebSocket(url)
  socket.onopen = () => (live.connected = true)
  socket.onmessage = (event) => {
    const data = JSON.parse(event.data)
    if (data.loggedOut) return signedOut()
    live.overview = data.overview
    live.sessions = data.sessions
    live.tunnels = data.tunnels
  }
  socket.onclose = () => {
    live.connected = false
    socket = null
    if (!auth.user) return
    // the server restarts, or the login ended: ask which it is
    retry = setTimeout(async () => {
      try {
        await api.me()
      } catch (e) {
        if (e.status === 401) return signedOut()
      }
      if (auth.user) connect()
    }, 2000)
  }
}

function disconnect() {
  clearTimeout(retry)
  if (socket) {
    socket.onclose = null
    socket.close()
    socket = null
  }
  live.connected = false
  live.overview = null
  live.sessions = []
  live.tunnels = {}
}

export function signedOut() {
  auth.user = null
  disconnect()
}
setUnauthorizedHandler(signedOut)

export async function load() {
  try {
    auth.user = await api.me()
    connect()
  } catch {
    auth.user = null
  }
}

export async function login(username, password) {
  await api.login(username, password)
  await load()
}

export async function logout() {
  await api.logout()
  signedOut()
}

// after a change of the account: the name in the top bar and the default password warning
export async function refreshMe() {
  auth.user = await api.me()
}
