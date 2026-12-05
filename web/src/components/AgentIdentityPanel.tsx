'use client'

import { useState } from 'react'
import type { AgentIdentity } from '@/types'

const MODE: Record<AgentIdentity['mode'], { label: string; cls: string; note: string }> = {
  required: {
    label: 'Required',
    cls: 'border-green-700 bg-green-950 text-green-300',
    note: 'A request without a good signature from a registered agent is refused.',
  },
  warn: {
    label: 'Warn only',
    cls: 'border-amber-600 bg-amber-950 text-amber-300',
    note: 'Failed checks are recorded here and the call still goes on.',
  },
  off: {
    label: 'Off',
    cls: 'border-gray-700 bg-gray-900 text-gray-400',
    note: 'Agents are known by their API key alone.',
  },
}

function when(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

// Everything shown here is rendered as text by React. Agent-supplied values (the key id a
// request claimed) are never placed in HTML.
// A change returns null when it worked, or the sentence to show the person.
type Change = Promise<string | null>

interface Props {
  data: AgentIdentity | null
  onRegister?: (agent: string, publicKey: string) => Change
  onRevoke?: (keyid: string, reason: string) => Change
}

export default function AgentIdentityPanel({ data, onRegister, onRevoke }: Props) {
  const [agent, setAgent] = useState('')
  const [publicKey, setPublicKey] = useState('')
  const [revoking, setRevoking] = useState<string | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  if (!data) return null
  const mode = MODE[data.mode] ?? MODE.off
  const manage = Boolean(data.can_manage && onRegister && onRevoke)
  const agents = data.agents ?? []
  const chosen = agent || agents[0] || ''

  const run = async (change: Change, done: string, after: () => void) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    const problem = await change
    setBusy(false)
    if (problem) { setError(problem); return }
    setNotice(done)
    after()
  }

  if (!manage && data.mode === 'off' && data.keys.length === 0 && data.failures.length === 0) {
    return (
      <p className="text-gray-600 text-sm">
        Agent signatures are off. Agents are known by their API key alone.
      </p>
    )
  }

  return (
    <div className="space-y-6">
      <p className="flex flex-wrap items-center gap-3 text-sm text-gray-400">
        <span className={`inline-block border text-xs font-bold px-2 py-0.5 rounded ${mode.cls}`}>
          {mode.label}
        </span>
        <span>{mode.note}</span>
      </p>

      <div>
        <h3 className="text-xs text-gray-500 mb-2">Failed checks</h3>
        {data.failures.length === 0 ? (
          <p className="text-gray-600 text-sm">None recorded.</p>
        ) : (
          <div className="rounded-lg border border-gray-800 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-gray-900">
                <tr className="text-gray-500 text-left text-xs uppercase tracking-wide">
                  <th className="px-4 py-3 font-medium">Time</th>
                  <th className="px-4 py-3 font-medium">API key of</th>
                  <th className="px-4 py-3 font-medium">Why</th>
                  <th className="px-4 py-3 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {data.failures.map((f) => (
                  <tr key={f.id} className="border-t border-gray-800">
                    <td className="px-4 py-3 text-gray-500 text-xs whitespace-nowrap">{when(f.at)}</td>
                    <td className="px-4 py-3 font-mono text-xs text-white">{f.agent || '–'}</td>
                    <td className="px-4 py-3 text-gray-300">
                      {f.reason}
                      {f.keyid && (
                        <span className="block font-mono text-xs text-gray-600">claimed key {f.keyid}</span>
                      )}
                    </td>
                    <td className={`px-4 py-3 font-semibold whitespace-nowrap ${f.refused ? 'text-red-400' : 'text-amber-400'}`}>
                      {f.refused ? 'Refused' : 'Let through'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div>
        <h3 className="text-xs text-gray-500 mb-2">Registered signing keys</h3>
        {data.keys.length === 0 ? (
          <p className="text-gray-600 text-sm">
            No agent has a signing key yet.
            {data.mode === 'required' && ' Every agent request is being refused.'}
          </p>
        ) : (
          <div className="rounded-lg border border-gray-800 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-gray-900">
                <tr className="text-gray-500 text-left text-xs uppercase tracking-wide">
                  <th className="px-4 py-3 font-medium">Agent</th>
                  <th className="px-4 py-3 font-medium">Key id</th>
                  <th className="px-4 py-3 font-medium">Registered</th>
                  <th className="px-4 py-3 font-medium">State</th>
                  {manage && <th className="px-4 py-3 font-medium"><span className="sr-only">Change</span></th>}
                </tr>
              </thead>
              <tbody>
                {data.keys.map((k) => (
                  <tr key={k.keyid} className="border-t border-gray-800">
                    <td className="px-4 py-3 font-mono text-xs text-white">{k.agent}</td>
                    <td className="px-4 py-3 font-mono text-xs text-gray-400">{k.keyid}</td>
                    <td className="px-4 py-3 text-gray-500 text-xs whitespace-nowrap">{when(k.registered_at)}</td>
                    <td className={`px-4 py-3 text-xs ${k.revoked_at ? 'text-red-400' : 'text-green-400'}`}>
                      {k.revoked_at ? `Revoked ${when(k.revoked_at)}` : 'In use'}
                      {k.revoked_reason && <span className="block text-gray-500">{k.revoked_reason}</span>}
                    </td>
                    {manage && (
                      <td className="px-4 py-3 text-right">
                        {!k.revoked_at && revoking !== k.keyid && (
                          <button
                            type="button"
                            onClick={() => { setRevoking(k.keyid); setReason(''); setError(null); setNotice(null) }}
                            className="rounded border border-red-800 px-3 py-1.5 text-xs text-red-300 hover:bg-red-950"
                          >
                            Revoke
                          </button>
                        )}
                        {revoking === k.keyid && (
                          <form
                            className="flex flex-wrap items-center justify-end gap-2"
                            onSubmit={(e) => {
                              e.preventDefault()
                              if (!onRevoke || !reason.trim()) return
                              run(onRevoke(k.keyid, reason.trim()), `Revoked the key for ${k.agent}.`, () => setRevoking(null))
                            }}
                          >
                            <label className="sr-only" htmlFor={`revoke-${k.keyid}`}>Why this key is being revoked</label>
                            <input
                              id={`revoke-${k.keyid}`}
                              value={reason}
                              onChange={(e) => setReason(e.target.value)}
                              maxLength={200}
                              autoFocus
                              placeholder="Why? (kept in the audit log)"
                              className="w-56 rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-white"
                            />
                            <button
                              type="submit"
                              disabled={busy || !reason.trim()}
                              className="rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-40"
                            >
                              Revoke for good
                            </button>
                            <button type="button" onClick={() => setRevoking(null)} className="px-2 py-1.5 text-xs text-gray-400">
                              Cancel
                            </button>
                          </form>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {error && <p role="alert" className="mt-3 text-sm text-red-300">{error}</p>}
        {notice && <p role="status" className="mt-3 text-sm text-green-300">{notice}</p>}

        {manage && (
          <form
            className="mt-4 space-y-3 rounded-lg border border-gray-800 p-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (!onRegister || !chosen || !publicKey.trim()) return
              if (publicKey.includes('PRIVATE KEY')) {
                // Stopped here, so the private key is never sent anywhere.
                setPublicKey('')
                setNotice(null)
                setError('That is a private key, so it was not sent. Paste the public key (the .pub file) instead.')
                return
              }
              run(onRegister(chosen, publicKey.trim()), `Registered a signing key for ${chosen}.`, () => setPublicKey(''))
            }}
          >
            <h4 className="text-sm font-semibold text-white">Register a signing key</h4>
            {agents.length === 0 ? (
              <p className="text-sm text-gray-500">No agent API key is configured, so there is no agent to register a key for.</p>
            ) : (
              <>
                <div>
                  <label htmlFor="agent-key-agent" className="block text-xs text-gray-400 mb-1">Agent</label>
                  <select
                    id="agent-key-agent"
                    value={chosen}
                    onChange={(e) => setAgent(e.target.value)}
                    className="rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-sm text-white"
                  >
                    {agents.map((a) => <option key={a} value={a}>{a}</option>)}
                  </select>
                </div>
                <div>
                  <label htmlFor="agent-key-pem" className="block text-xs text-gray-400 mb-1">
                    Public key (the .pub file). Never paste the private key: it stays on the agent&apos;s machine.
                  </label>
                  <textarea
                    id="agent-key-pem"
                    value={publicKey}
                    onChange={(e) => setPublicKey(e.target.value)}
                    rows={4}
                    spellCheck={false}
                    placeholder="-----BEGIN PUBLIC KEY-----"
                    className="w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 font-mono text-xs text-white"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy || !publicKey.trim()}
                  className="rounded bg-blue-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40"
                >
                  Register key
                </button>
              </>
            )}
          </form>
        )}
      </div>
    </div>
  )
}
