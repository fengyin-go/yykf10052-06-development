/** 可信链判定（S11）接口封装：链资格依据、候选路径、在线验证与复核清单。 */
import { request } from './client'

export interface TrustFinding {
  code: string
  category: string
  category_label: string
  severity: string
  node?: string | null
  role?: string
  message: string
  path_id?: string
}

export interface TrustNode {
  cert_id: string
  role: string
  round_id?: string | null
  confirmation_id?: string | null
  scope?: string[]
  conditions?: Record<string, unknown>
  exists?: boolean
  status?: string
}

export interface TrustPath {
  id: number
  path_id: string
  leaf: string
  intermediates: string[]
  root: string
  node_ids: string[]
  version?: string
  candidate_order: number
  round_id?: string | null
  status: string
  selected?: boolean
  bindings?: Record<string, { round_id?: string | null; confirmed?: boolean; missing_round?: boolean }>
  last_evaluation?: { valid?: boolean; mixed?: boolean; blockers?: string[] }
}

export interface AdoptedChain {
  rule_id: string
  rule_version: string
  captured_at: string
  verification_id: string
  leaf: string
  path_id: string
  node_ids: string[]
  nodes: TrustNode[]
}

export interface TrustVerification {
  id: number
  verification_id: string
  leaf: string
  path_id: string
  state: string
  response_returned: boolean
  result: string
  valid: boolean
  mixed: boolean
  submitted_at?: string
  recovered_at?: string | null
  adopted_chain: AdoptedChain
  checklist: TrustFinding[]
  reviews: Array<Record<string, unknown>>
  events?: Array<Record<string, unknown>>
  note?: string
}

export interface ChecklistResponse {
  ok: boolean
  total: number
  items: Array<TrustFinding & { item_id: string; verification_id: string; source?: string }>
  groups: Record<string, { label: string; items: Array<TrustFinding & { item_id: string }> }>
  category_labels: Record<string, string>
}

async function jsonOrThrow<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init)
  const data = await response.json().catch(() => ({}))
  if (!response.ok) {
    const detail = (data as { detail?: string; message?: string }).detail
      ?? (data as { message?: string }).message
      ?? `接口返回 ${response.status}`
    const error = new Error(detail) as Error & { status?: number }
    error.status = response.status
    throw error
  }
  return data as T
}

function post<T>(path: string, body?: Record<string, unknown>): Promise<T> {
  return jsonOrThrow<T>(path, { method: 'POST', body: JSON.stringify(body ?? {}) })
}

export interface BasisCondition {
  code: string
  label: string
  applies_to: string
}

export const trustApi = {
  basis: () => jsonOrThrow<{ ok: boolean; basis: {
    rule_id: string; rule_version: string; rule_name: string
    conditions: BasisCondition[]; categories: Record<string, string>
  } }>('/api/trust/basis'),

  demoScenario: () => post<{ ok: boolean; message: string; verification_id: string; paths: string[] }>(
    '/api/trust/demo-scenario',
  ),

  validPath: (leaf: string) => jsonOrThrow<{
    ok: boolean; valid: boolean; message: string
    nodes: string[]; node_count: number
    node_details?: TrustNode[]; path?: TrustPath
    evaluation?: { valid: boolean; mixed: boolean; findings: TrustFinding[] }
  }>(`/api/chain/valid-path?leaf=${encodeURIComponent(leaf)}`),

  listPaths: (leaf: string) => jsonOrThrow<{ ok: boolean; items: TrustPath[]; total: number }>(
    `/api/chain/paths?leaf=${encodeURIComponent(leaf)}`,
  ),

  listVerifications: (leaf: string) => jsonOrThrow<{ ok: boolean; items: TrustVerification[]; total: number }>(
    `/api/ocsp/verifications?leaf=${encodeURIComponent(leaf)}`,
  ),

  getVerification: (vid: string) => jsonOrThrow<{ ok: boolean; verification: TrustVerification }>(
    `/api/ocsp/verifications/${encodeURIComponent(vid)}`,
  ),

  checklist: (params: { verification_id?: string; leaf?: string } = {}) => {
    const query = new URLSearchParams()
    if (params.verification_id) query.set('verification_id', params.verification_id)
    if (params.leaf) query.set('leaf', params.leaf)
    const qs = query.toString()
    return jsonOrThrow<ChecklistResponse>(`/api/ocsp/checklist${qs ? `?${qs}` : ''}`)
  },

  recover: (vid: string) => post<{ ok: boolean; message: string; adopted_chain: AdoptedChain }>(
    `/api/ocsp/verifications/${encodeURIComponent(vid)}/recover`,
  ),

  review: (vid: string, pathId: string) => post<{
    ok: boolean; decision: string; message: string; can_issue_chain?: boolean
    reverify_required?: boolean; blocked_findings?: TrustFinding[]
    original_chain?: TrustNode[]; new_chain?: TrustNode[]
  }>(`/api/ocsp/verifications/${encodeURIComponent(vid)}/review`, { path_id: pathId }),

  confirmCertificate: (certId: string, round: number) => post<{ ok: boolean; message: string }>(
    `/api/trust/certificates/${encodeURIComponent(certId)}/confirm`, { round },
  ),

  confirmPath: (pathId: string) => post<{ ok: boolean; message: string; path: TrustPath }>(
    `/api/trust/paths/${encodeURIComponent(pathId)}/confirm`,
  ),
}
