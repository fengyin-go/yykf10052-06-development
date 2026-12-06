import { createRouter, createWebHistory } from 'vue-router'

import Overview from '@/views/Overview.vue'
import TrustChainView from '@/views/TrustChainView.vue'
import WorkbenchView from '@/views/WorkbenchView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'overview', component: Overview },
    { path: '/trust-chain', name: 'trust-chain', component: TrustChainView },
    { path: '/:moduleKey', name: 'module', component: WorkbenchView, props: true },
  ],
})

export default router
