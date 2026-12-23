// The JSON API of ArsPandServer. Every URL is relative to the page, so the panel works under any path prefix.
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

// |fields|: an array of [name, value] pairs, sent as a form (a name may repeat)
async function request(method, path, fields) {
  const init = { method, credentials: 'same-origin', headers: {} }
  if (method === 'POST') {
    init.headers['X-Requested-With'] = 'arspand' // the server refuses a POST without it (another site cannot add it)
    init.body = new URLSearchParams(fields || [])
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
  if (res.status === 401 && path !== 'api/me' && unauthorizedHandler) unauthorizedHandler()
  if (!res.ok || !json) throw new ApiError((json && json.error) || `Error ${res.status}`, res.status)
  return json
}

export const api = {
  me: () => request('GET', 'api/me'),
  login: (username, password) => request('POST', 'api/login', [['username', username], ['password', password]]),
  logout: () => request('POST', 'api/logout'),
  disconnect: (id) => request('POST', 'api/disconnect', [['id', id]]),
  settings: () => request('GET', 'api/settings'),
  saveSettings: (fields) => request('POST', 'api/settings', fields),
  changePassword: (current, password) => request('POST', 'api/password', [['current', current], ['password', password]]),
  restart: () => request('POST', 'api/restart'),
}
