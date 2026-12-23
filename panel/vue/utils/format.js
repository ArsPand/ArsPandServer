/** Bytes -> "12.3 GB" (binary units: 1 GB = 1024 MB, like MikroTik). */
export function formatBytes(value) {
  let bytes = Number(value)
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 Bytes'
  const units = ['Bytes', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  while (bytes >= 1024 && i < units.length - 1) {
    bytes /= 1024
    i++
  }
  if (i <= 2) return `${Math.floor(bytes)} ${units[i]}`
  return `${bytes.toFixed(i === 3 ? 1 : 2)} ${units[i]}`
}

/** Seconds -> "2 days 5 hours" (the two largest units). */
export function formatDuration(totalSeconds) {
  let rest = Math.max(0, Math.floor(Number(totalSeconds) || 0))
  const out = []
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['min', 60], ['sec', 1]]) {
    const n = Math.floor(rest / size)
    rest -= n * size
    if (n > 0 && out.length < 2) out.push(`${n} ${unit}${n > 1 && (unit === 'day' || unit === 'hour') ? 's' : ''}`)
  }
  return out.join(' ') || '0 sec'
}
