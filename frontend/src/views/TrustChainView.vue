<template>
  <section class="page trust-page" data-testid="trust-chain-page">
    <header class="page-head">
      <div>
        <h2>可信链判定 · 在线验证受理</h2>
        <p class="page-desc">
          根证书与中间证书共同生效的链签发条件：核对末端证书与完整有效链，
          拦截跨确认轮次的混合链，验链结果同步复核清单并固化采用链快照。
        </p>
      </div>
      <div class="page-actions">
        <button class="btn primary" data-testid="load-demo" type="button" :disabled="busy === 'demo'" @click="loadDemo">
          {{ busy === 'demo' ? '装载中…' : '载入 S11 演示场景（L / I1 / I2 / C1 / V17）' }}
        </button>
        <button class="btn" data-testid="refresh" type="button" @click="reloadAll">刷新</button>
      </div>
    </header>

    <p v-if="errorMessage" class="error-text" data-testid="trust-error">{{ errorMessage }}</p>
    <p v-if="actionMessage" class="trust-ok" data-testid="trust-action-message">{{ actionMessage }}</p>

    <div class="rule-card" data-testid="basis-card">
      <div class="rule-head">
        <strong>{{ basis?.rule_name ?? '链资格依据加载中…' }}</strong>
        <span class="rule-version">{{ basis?.rule_id }} · {{ basis?.rule_version }}</span>
      </div>
      <ul class="rule-list">
        <li v-for="cond in basis?.conditions ?? []" :key="cond.code">
          <code>{{ cond.code }}</code>
          <span>{{ cond.label }}</span>
          <em>共同生效：{{ cond.applies_to }}</em>
        </li>
      </ul>
    </div>

    <form class="filter-bar trust-query" @submit.prevent="queryPath()">
      <label class="filter-item">
        <span>末端证书编号</span>
        <input v-model="leaf" data-testid="trust-leaf-input" placeholder="例如 L" />
      </label>
      <button class="btn primary" data-testid="query-valid-path" type="submit">查询一次有效路径</button>
      <span v-if="validPath" :class="['valid-badge', validPath.valid ? 'is-valid' : 'is-invalid']" data-testid="path-validity">
        {{ validPath.valid ? `有效路径 · ${validPath.node_count} 个节点` : '无有效路径' }}
      </span>
    </form>

    <div v-if="validPath" class="chain-flow" data-testid="chain-flow">
      <template v-for="(nodeId, idx) in validPath.nodes" :key="`${nodeId}-${idx}`">
        <div class="chain-node" :class="roleClass(nodeId)">
          <span class="chain-role">{{ nodeRole(nodeId) }}</span>
          <strong data-testid="chain-node">{{ nodeId }}</strong>
          <small>{{ nodeRound(nodeId) }}</small>
        </div>
        <span v-if="idx < validPath.nodes.length - 1" class="chain-arrow">→</span>
      </template>
    </div>

    <div class="trust-grid">
      <div class="trust-panel">
        <h3>候选链版本（都指向 {{ leaf || '—' }}）</h3>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>链编号</th><th>版本</th><th>节点（末端→根）</th><th>候选</th><th>状态</th><th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in paths" :key="p.path_id" :data-testid="`path-row-${p.path_id}`"
                  :class="{ selected: p.selected }">
                <td>{{ p.path_id }}<span v-if="p.selected" class="tag tag-blue">已选</span></td>
                <td>{{ p.version }}</td>
                <td class="mono">{{ p.node_ids.join(' → ') }}</td>
                <td>#{{ p.candidate_order }}</td>
                <td>
                  <span :class="['status-pill', statusClass(p.status)]">{{ p.status }}</span>
                  <span v-if="p.last_evaluation?.mixed" class="tag tag-red">混合链</span>
                </td>
                <td class="row-actions">
                  <button class="link" type="button" :data-testid="`confirm-path-${p.path_id}`"
                          :disabled="busy === p.path_id" @click="confirmPath(p.path_id)">确认链</button>
                  <button class="link" type="button" @click="selectV(pickVidForPath(p.path_id))">查看验证单</button>
                </td>
              </tr>
              <tr v-if="!paths.length">
                <td colspan="6" class="empty-state">暂无候选链，可先点击“载入 S11 演示场景”</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="trust-panel">
        <h3>在线验证单（采用链快照）</h3>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr><th>验证编号</th><th>末端</th><th>采用链</th><th>状态</th><th>结论</th><th>操作</th></tr>
            </thead>
            <tbody>
              <tr v-for="v in verifications" :key="v.verification_id"
                  :class="{ selected: v.verification_id === selectedVid }"
                  :data-testid="`v-row-${v.verification_id}`">
                <td class="mono">{{ v.verification_id }}</td>
                <td>{{ v.leaf }}</td>
                <td class="mono">{{ v.path_id }}</td>
                <td><span :class="['status-pill', verifyStateClass(v.state)]">{{ v.state }}</span></td>
                <td>
                  <span :class="['tag', v.valid ? 'tag-green' : 'tag-red']">{{ v.result }}</span>
                  <span v-if="v.mixed" class="tag tag-red">混合</span>
                </td>
                <td class="row-actions">
                  <button class="link" type="button" @click="selectV(v.verification_id)">回查</button>
                  <button class="link" type="button" :disabled="busy === `recover-${v.verification_id}`"
                          @click="recover(v.verification_id)">中断恢复</button>
                </td>
              </tr>
              <tr v-if="!verifications.length">
                <td colspan="6" class="empty-state">暂无在线验证单</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <section v-if="detail" class="trust-panel detail-panel" data-testid="verification-detail">
      <div class="detail-head">
        <h3>验证单 {{ detail.verification_id }} 的采用确认链（不可变快照）</h3>
        <div class="detail-actions">
          <button class="btn" type="button" :disabled="busy === 'confirm-i2'" @click="confirmI2">
            确认 I2（R2）
          </button>
          <button class="btn primary" type="button" :disabled="busy === 'review-P2-I2'"
                  @click="review('P2-I2')">复核 I2 新链</button>
          <button class="btn" type="button" :disabled="busy === 'review-P2-MIX'"
                  @click="review('P2-MIX')">复核混合候选 P2-MIX</button>
        </div>
      </div>

      <div class="snapshot-chain">
        <template v-for="(n, idx) in detail.adopted_chain.nodes" :key="`${n.cert_id}-${idx}`">
          <div class="chain-node compact" :class="roleClass(n.cert_id)">
            <span class="chain-role">{{ n.role }}</span>
            <strong>{{ n.cert_id }}</strong>
            <small>{{ n.round_id ?? '无轮次' }} · {{ n.confirmation_id ?? '无确认依据' }}</small>
          </div>
          <span v-if="idx < detail.adopted_chain.nodes.length - 1" class="chain-arrow">→</span>
        </template>
      </div>
      <p class="snapshot-meta">
        固化时间 {{ detail.adopted_chain.captured_at }} · 依据 {{ detail.adopted_chain.rule_version }}
        · 后续确认另一条链不会改写本快照（重查三节点与当日确认依据一致）
      </p>

      <h4>复核清单（验链结果同步，分类标明）</h4>
      <div class="checklist-groups">
        <div v-for="group in checklistGroups" :key="group.category" class="check-group"
             :data-testid="`check-group-${group.category}`">
          <div :class="['check-group-title', `cat-${group.category}`]">
            {{ group.label }}（{{ group.items.length }}）
          </div>
          <ul>
            <li v-for="item in group.items" :key="item.item_id ?? item.message"
                :data-testid="`check-item-${item.category}`">
              <span :class="['severity-dot', `sev-${item.severity}`]"></span>
              <span class="mono">{{ item.code }}</span>
              <span>{{ item.message }}</span>
              <em v-if="item.path_id">@{{ item.path_id }}</em>
            </li>
            <li v-if="!group.items.length" class="check-empty">无条目</li>
          </ul>
        </div>
      </div>

      <div v-if="detail.reviews.length" class="reviews">
        <h4>复核结论留痕</h4>
        <ol>
          <li v-for="(rv, idx) in detail.reviews" :key="idx" :data-testid="`review-${idx}`">
            <span :class="['tag', reviewTagClass(String(rv.decision))]">{{ reviewLabel(String(rv.decision)) }}</span>
            <span>{{ String(rv.message ?? '') }}</span>
          </li>
        </ol>
      </div>
    </section>

    <footer class="page-foot">
      <span>可信链判定规则版本：{{ basis?.rule_version ?? '—' }}</span>
      <span v-if="errorMessage" class="error-text">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'

import {
  trustApi,
  type BasisCondition,
  type ChecklistResponse,
  type TrustPath,
  type TrustVerification,
} from '@/api/trust'

const leaf = ref('L')
const basis = ref<{ rule_id: string; rule_version: string; rule_name: string; conditions: BasisCondition[] } | null>(null)
const validPath = ref<Awaited<ReturnType<typeof trustApi.validPath>> | null>(null)
const paths = ref<TrustPath[]>([])
const verifications = ref<TrustVerification[]>([])
const selectedVid = ref('V17')
const detail = ref<TrustVerification | null>(null)
const checklist = ref<ChecklistResponse | null>(null)
const busy = ref('')
const errorMessage = ref('')
const actionMessage = ref('')

const checklistGroups = ref<Array<{
  category: string
  label: string
  items: ChecklistResponse['groups'][string]['items']
}>>([])

function roleOf(nodeId: string): string {
  if (nodeId === 'L') return '末端证书'
  if (nodeId === 'C1') return '根证书'
  const node = validPath.value?.node_details?.find((n) => n.cert_id === nodeId)
  if (node?.role) return node.role
  const path = paths.value.find((p) => p.node_ids.includes(nodeId))
  if (path) {
    if (nodeId === path.root) return '根证书'
    if (path.intermediates.includes(nodeId)) return '中间证书'
    if (nodeId === path.leaf) return '末端证书'
  }
  return '证书'
}

function nodeRole(nodeId: string): string {
  return roleOf(nodeId)
}

function nodeRound(nodeId: string): string {
  const node = validPath.value?.node_details?.find((n) => n.cert_id === nodeId)
  return node?.round_id ? `确认轮次 ${node.round_id}` : '轮次待确认'
}

function roleClass(nodeId: string): string {
  const role = roleOf(nodeId)
  if (role.includes('根')) return 'role-root'
  if (role.includes('中间')) return 'role-intermediate'
  return 'role-leaf'
}

function statusClass(status: string): string {
  if (status === '已确认') return 'pill-green'
  if (status === '待确认') return 'pill-amber'
  if (status === '已撤回') return 'pill-red'
  return 'pill-gray'
}

function verifyStateClass(state: string): string {
  if (state === '已完成' || state === '已恢复') return 'pill-green'
  if (state === '已中断' || state === '已提交') return 'pill-amber'
  return 'pill-gray'
}

function reviewLabel(decision: string): string {
  return {
    continue_original: '采用原链继续',
    reverify_required: '需重新验证',
    blocked_mixed_chain: '拦截混合链',
  }[decision] ?? decision
}

function reviewTagClass(decision: string): string {
  if (decision === 'blocked_mixed_chain') return 'tag-red'
  if (decision === 'reverify_required') return 'tag-amber'
  return 'tag-green'
}

function pickVidForPath(_pathId: string): string {
  const match = verifications.value.find((v) => v.path_id === _pathId)
  return match?.verification_id ?? selectedVid.value
}

function applyChecklist(data: ChecklistResponse) {
  checklist.value = data
  checklistGroups.value = Object.entries(data.groups).map(([category, group]) => ({
    category,
    label: group.label,
    items: group.items,
  }))
}

async function loadBasis() {
  try {
    const data = await trustApi.basis()
    basis.value = data.basis
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '链资格依据加载失败'
  }
}

async function loadPathsAndV() {
  const [pathRes, vRes] = await Promise.all([
    trustApi.listPaths(leaf.value || 'L'),
    trustApi.listVerifications(leaf.value || 'L'),
  ])
  paths.value = pathRes.items
  verifications.value = vRes.items
  if (!selectedVid.value && verifications.value.length) {
    selectedVid.value = verifications.value[0].verification_id
  }
}

async function loadDetail(vid: string) {
  selectedVid.value = vid
  const [vRes, clRes] = await Promise.all([
    trustApi.getVerification(vid),
    trustApi.checklist({ verification_id: vid }),
  ])
  detail.value = vRes.verification
  applyChecklist(clRes)
}

async function queryPath(soft = false) {
  errorMessage.value = ''
  actionMessage.value = ''
  try {
    validPath.value = await trustApi.validPath(leaf.value.trim() || 'L')
  } catch (error) {
    validPath.value = null
    const status = (error as { status?: number }).status
    // 空库/未登记候选属于正常初始态，引导用户载入演示场景，不报红。
    if (!soft || (status !== 404 && status !== 422)) {
      errorMessage.value = error instanceof Error ? error.message : '有效路径查询失败'
    }
  }
}

async function reloadAll() {
  errorMessage.value = ''
  try {
    await loadBasis()
    await loadPathsAndV()
    // 优先回查当前选中单；不存在时退到列表第一张；空库则清空详情。
    const stillExists = verifications.value.some((v) => v.verification_id === selectedVid.value)
    if (!stillExists) {
      selectedVid.value = verifications.value[0]?.verification_id ?? ''
    }
    if (selectedVid.value) {
      try {
        await loadDetail(selectedVid.value)
      } catch (error) {
        if ((error as { status?: number }).status !== 404) throw error
        detail.value = null
        checklistGroups.value = []
      }
    } else {
      detail.value = null
      checklistGroups.value = []
    }
    await queryPath(true)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '刷新失败'
  }
}

async function loadDemo() {
  busy.value = 'demo'
  errorMessage.value = ''
  actionMessage.value = ''
  try {
    const res = await trustApi.demoScenario()
    leaf.value = 'L'
    selectedVid.value = res.verification_id
    await reloadAll()
    actionMessage.value = res.message
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '演示场景装载失败'
  } finally {
    busy.value = ''
  }
}

async function selectV(vid: string) {
  errorMessage.value = ''
  try {
    await loadDetail(vid)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '验证单回查失败'
  }
}

async function recover(vid: string) {
  busy.value = `recover-${vid}`
  errorMessage.value = ''
  try {
    const res = await trustApi.recover(vid)
    actionMessage.value = res.message
    await Promise.all([loadPathsAndV(), loadDetail(vid)])
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '恢复失败'
  } finally {
    busy.value = ''
  }
}

async function confirmI2() {
  busy.value = 'confirm-i2'
  errorMessage.value = ''
  try {
    const res = await trustApi.confirmCertificate('I2', 2)
    actionMessage.value = res.message
    await loadPathsAndV()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : 'I2 确认失败'
  } finally {
    busy.value = ''
  }
}

async function review(pathId: string) {
  busy.value = `review-${pathId}`
  errorMessage.value = ''
  try {
    const res = await trustApi.review(selectedVid.value, pathId)
    actionMessage.value = res.message
    await Promise.all([loadPathsAndV(), loadDetail(selectedVid.value)])
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '复核失败'
  } finally {
    busy.value = ''
  }
}

async function confirmPath(pathId: string) {
  busy.value = pathId
  errorMessage.value = ''
  try {
    const res = await trustApi.confirmPath(pathId)
    actionMessage.value = res.message
    await Promise.all([loadPathsAndV(), queryPath()])
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '链确认失败'
  } finally {
    busy.value = ''
  }
}

onMounted(reloadAll)
</script>

<style scoped>
.trust-ok { color: #175849; background: #e6ede7; border: 1px solid #cfdbd5; border-radius: 8px; padding: 8px 12px; font-size: 13px; }
.rule-card { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin: 12px 0; }
.rule-head { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: baseline; justify-content: space-between; }
.rule-version { color: var(--muted); font-size: 12px; font-family: monospace; }
.rule-list { list-style: none; margin: 10px 0 0; padding: 0; display: grid; gap: 6px; }
.rule-list li { display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: center; font-size: 13px; }
.rule-list code { background: #eef3ef; border-radius: 4px; padding: 2px 6px; font-size: 12px; color: #173c32; }
.rule-list em { font-style: normal; color: var(--muted); font-size: 12px; }
.trust-query { align-items: center; }
.valid-badge { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }
.valid-badge.is-valid { background: #e3f4e8; color: #166534; }
.valid-badge.is-invalid { background: #fde8e6; color: #b42318; }
.chain-flow, .snapshot-chain { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin: 14px 0; }
.chain-node { display: flex; flex-direction: column; gap: 2px; min-width: 132px; background: #fff; border: 2px solid var(--border); border-radius: 10px; padding: 10px 14px; }
.chain-node.compact { min-width: 120px; padding: 8px 12px; }
.chain-node strong { font-size: 18px; font-family: 'IBM Plex Mono', monospace; }
.chain-node small { color: var(--muted); font-size: 11px; }
.chain-role { font-size: 11px; color: #fff; background: #708c70; border-radius: 4px; padding: 1px 6px; align-self: flex-start; }
.chain-node.role-root { border-color: #173c32; }
.chain-node.role-root .chain-role { background: #173c32; }
.chain-node.role-intermediate { border-color: #ab6e29; }
.chain-node.role-intermediate .chain-role { background: #ab6e29; }
.chain-node.role-leaf { border-color: #1f6feb; }
.chain-node.role-leaf .chain-role { background: #1f6feb; }
.chain-arrow { font-size: 22px; color: #708c70; font-weight: 700; }
.trust-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin: 16px 0; }
.trust-panel { background: transparent; }
.trust-panel h3, .detail-panel h3 { margin: 4px 0 10px; font-size: 16px; }
.detail-panel { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
.detail-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
.detail-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.snapshot-meta { color: var(--muted); font-size: 12px; margin: 4px 0 12px; }
h4 { margin: 14px 0 8px; font-size: 14px; }
.checklist-groups { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
.check-group { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: #fafbfc; }
.check-group-title { font-size: 13px; font-weight: 700; margin-bottom: 6px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
.cat-chain_version_change { color: #1d4ed8; }
.cat-condition_unmet { color: #b45309; }
.cat-round_mismatch { color: #b42318; }
.cat-scope_violation { color: #b42318; }
.check-group ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; }
.check-group li { display: flex; flex-wrap: wrap; gap: 6px; align-items: baseline; font-size: 12.5px; line-height: 1.5; }
.check-group li code { background: #eef3ef; border-radius: 4px; padding: 0 5px; font-size: 11px; }
.check-group li em { font-style: normal; color: var(--muted); }
.check-empty { color: var(--muted); }
.severity-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex: none; align-self: center; }
.sev-error { background: #dc2626; }
.sev-warning { background: #d97706; }
.sev-info { background: #2563eb; }
.reviews ol { margin: 0; padding-left: 20px; display: grid; gap: 6px; font-size: 13px; }
.tag { display: inline-block; border-radius: 999px; padding: 1px 8px; font-size: 11px; font-weight: 700; margin-right: 6px; white-space: nowrap; }
.tag-blue { background: #dbeafe; color: #1d4ed8; }
.tag-green { background: #dcfce7; color: #166534; }
.tag-amber { background: #fef3c7; color: #92400e; }
.tag-red { background: #fee2e2; color: #b91c1c; }
.pill { display: inline-block; border-radius: 6px; padding: 1px 8px; font-size: 12px; }
.pill-green { background: #e3f4e8; color: #166534; }
.pill-amber { background: #fdf0d9; color: #92400e; }
.pill-red { background: #fde8e6; color: #b42318; }
.pill-gray { background: #eef1f4; color: #475569; }
.mono { font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 12px; }
tr.selected td { background: #f0f7ff; }
@media (max-width: 1100px) { .trust-grid { grid-template-columns: 1fr; } }
</style>
