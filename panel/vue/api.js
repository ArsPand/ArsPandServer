// The JSON API of ArsPandServer. Every URL is relative to the page, so the panel works under any access path.
export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

let unauthorizedHandler = null
export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn
}

async function request(method, path, fields) {
  const init = { method, credentials: 'same-origin', headers: {} }
  if (method === 'POST') {
    init.headers['X-Requested-With'] = 'arspand' // the server refuses a POST without it (another site cannot add it)
    init.body = new URLSearchParams(fields || {})
  }
  let res
  try {
    res = await fetch(path, init)
  } catch {
    throw new ApiError('Cannot reach the server. Check your connection.')
  }
  let json = null
  try {
    json = await res.json()
  } catch { /* not JSON */ }
  if (res.status === 401 && path !== 'api/me' && path !== 'api/login' && unauthorizedHandler) unauthorizedHandler()
  if (!res.ok || !json) throw new ApiError((json && json.error) || `Error ${res.status}`, res.status)
  return json
}

const get = (path) => request('GET', path)
const post = (path, fields) => request('POST', path, fields)

export const api = {
  me: () => get('api/me'),
  login: (username, password) => post('api/login', { username, password }),
  logout: () => post('api/logout'),
  disconnect: (id) => post('api/disconnect', { id }),
  tunnels: () => get('api/tunnels'),
  saveTunnel: (tunnel) => post('api/tunnel', tunnel),
  enableTunnel: (id, enabled) => post('api/tunnel/enable', { id, enabled }),
  deleteTunnel: (id) => post('api/tunnel/delete', { id }),
  users: () => get('api/users'),
  saveUser: (user) => post('api/user', user),
  deleteUser: (name) => post('api/user/delete', { name }),
  settings: () => get('api/settings'),
  saveSettings: (changed) => post('api/settings', changed),
  saveAccount: (account) => post('api/account', account),
  makeCertificate: (name) => post('api/certificate', { name }),
  restart: () => post('api/restart'),
}
