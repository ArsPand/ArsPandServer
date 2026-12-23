import { onBeforeUnmount, onMounted, ref } from '../../../res/vue.esm-browser.prod.js'

export default {
  name: 'BackToTop',
  setup() {
    const visible = ref(false)
    const onScroll = () => (visible.value = window.scrollY > 20)

    // quick ease-out scroll (~300 ms)
    function toTop() {
      const from = window.scrollY
      const start = performance.now()
      const step = (now) => {
        const t = Math.min(1, (now - start) / 300)
        window.scrollTo(0, from * (1 - (1 - Math.pow(1 - t, 3))))
        if (t < 1) requestAnimationFrame(step)
      }
      requestAnimationFrame(step)
    }

    onMounted(() => {
      window.addEventListener('scroll', onScroll, { passive: true })
      onScroll()
    })
    onBeforeUnmount(() => window.removeEventListener('scroll', onScroll))
    return { visible, toTop }
  },
  template: `
    <button type="button" class="btn btn-sm icon-btn" id="btn-back-to-top" aria-label="Back to top" :style="{ display: visible ? 'block' : 'none' }" @click="toTop">
      <i class="fa fa-arrow-up"></i>
    </button>
  `,
}
