// Generated from the Vue SFC layout: one component per file, no build step needed.
import AppModal from './AppModal.js'
import BaseButton from './BaseButton.js'
import { useConfirmState } from '../../composables/useConfirm.js'

export default {
  name: 'ConfirmHost',
  components: { AppModal, BaseButton },
  props: {},
  setup(props, { emit }) {
  const { state, answer } = useConfirmState()

    return { useConfirmState, state, answer }
  },
  template: `
  <AppModal :model-value="state.open" :title="state.title" size="sm" @update:model-value="(v) => !v && answer(false)">
    <p class="mb-0" style="white-space: pre-line">{{ state.message }}</p>
    <template #footer>
      <BaseButton variant="secondary" @click="answer(false)">{{ state.cancelText }}</BaseButton>
      <BaseButton :variant="state.variant" @click="answer(true)">{{ state.confirmText }}</BaseButton>
    </template>
  </AppModal>
  `,
}
