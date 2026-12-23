import { nextTick, onBeforeUnmount, ref } from '../../../res/vue.esm-browser.prod.js'

// Bootstrap-like dropdown. The menu lives INSIDE the wrapper (like the original markup), so the theme's CSS
// (font sizes, paddings, .navbar-dropdown rules) applies unchanged, and it scrolls with the page.
// Like Popper: if there is no room below the trigger it opens upwards (when there is more room above),
// and it is kept inside the viewport horizontally.
export default {
  name: 'DropdownMenu',
  props: {
    align: { type: String, default: '' }, // '' | 'end'
    menuClass: { type: String, default: '' },
    wrapperClass: { type: String, default: '' },
    relative: { type: Boolean, default: true }, // false: let the theme position it (navbar menu)
  },
  setup(props) {
    const open = ref(false)
    const root = ref(null)
    const menu = ref(null)
    const flipUp = ref(false)
    const shiftEnd = ref(false)

    const onOutside = (e) => {
      if (root.value && !root.value.contains(e.target)) close()
    }
    const onKey = (e) => e.key === 'Escape' && close()

    // decides direction once, right after the menu is rendered (offsetHeight is not affected by the enter animation)
    function place() {
      flipUp.value = false
      shiftEnd.value = false
      if (!props.relative || !root.value || !menu.value) return
      const t = root.value.getBoundingClientRect()
      const h = menu.value.offsetHeight
      const w = menu.value.offsetWidth
      const below = window.innerHeight - t.bottom
      const above = t.top
      if (h > below && above > below) flipUp.value = true
      if (!props.align && t.left + w > window.innerWidth - 8) shiftEnd.value = true
    }

    async function show() {
      open.value = true
      document.addEventListener('mousedown', onOutside)
      document.addEventListener('touchstart', onOutside, { passive: true })
      document.addEventListener('keydown', onKey)
      await nextTick()
      place()
    }
    function close() {
      open.value = false
      document.removeEventListener('mousedown', onOutside)
      document.removeEventListener('touchstart', onOutside)
      document.removeEventListener('keydown', onKey)
    }
    const toggle = () => (open.value ? close() : show())
    onBeforeUnmount(close)

    function menuStyle() {
      const s = []
      if (props.align === 'end' || shiftEnd.value) s.push('right: 0', 'left: auto')
      if (flipUp.value) {
        // same gap as the theme gives below the trigger, but on top
        const gap = menu.value ? getComputedStyle(menu.value).marginTop : '0px'
        s.push('top: auto', 'bottom: 100%', 'margin-top: 0', `margin-bottom: ${gap}`)
      }
      return s.join('; ')
    }

    return { open, root, menu, flipUp, toggle, close, menuStyle }
  },
  template: `
    <span ref="root" :class="wrapperClass" :style="relative ? 'position: relative' : ''">
      <slot name="trigger" :toggle="toggle" :open="open" />
      <transition name="dd">
        <ul v-if="open" ref="menu" class="dropdown-menu show mb-dd" :class="[menuClass, { 'dd-flip': flipUp }]" :style="menuStyle()" @click="close">
          <slot :close="close" />
        </ul>
      </transition>
    </span>
  `,
}
