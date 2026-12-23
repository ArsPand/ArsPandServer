import { computed, ref, unref } from '../../res/vue.esm-browser.prod.js'

/** Click-to-sort: first click asc, second desc, third resets to the original order. */
export function useTableSort(source, accessors) {
  const key = ref(null)
  const dir = ref('asc')

  function toggle(k) {
    if (key.value !== k) {
      key.value = k
      dir.value = 'asc'
    } else if (dir.value === 'asc') {
      dir.value = 'desc'
    } else {
      key.value = null
      dir.value = 'asc'
    }
  }

  const sorted = computed(() => {
    const list = unref(source)
    if (!key.value) return list
    const get = accessors[key.value]
    const m = dir.value === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      const x = get(a)
      const y = get(b)
      return (x < y ? -1 : x > y ? 1 : 0) * m
    })
  })

  const icon = (k) => (key.value !== k ? 'fa-sort' : dir.value === 'asc' ? 'fa-sort-asc' : 'fa-sort-desc')

  return { sorted, key, dir, toggle, icon }
}
