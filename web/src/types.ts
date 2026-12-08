export interface EscrowAction {
  id: string
  rpc_id: string
  tool_name: string
  category: string
  risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  reason: string | null
  raw_arguments: Record<string, unknown>
  status: string
  rejection_reason: string | null
  submitted_by: string | null
  resolved_by: string | null
  created_at: string
  resolved_at: string | null
  execution_status?: 'SUCCEEDED' | 'FAILED' | 'UNKNOWN' | null
  execution_result?: string | null
  executed_at?: string | null
}

export interface AgentIdentity {
  mode: 'off' | 'warn' | 'required'
  keys: {
    keyid: string
    agent: string
    registered_at: string
    revoked_at: string | null
    revoked_reason: string | null
  }[]
  failures: {
    id: number
    at: string
    agent: string
    keyid: string
    reason: string
    refused: boolean
  }[]
  // Absent from a proxy older than the key management routes.
  agents?: string[]
  can_manage?: boolean
}
