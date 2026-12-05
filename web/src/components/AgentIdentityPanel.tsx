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
export default function AgentIdentityPanel({ data }: { data: AgentIdentity | null }) {
  if (!data) return null
  const mode = MODE[data.mode] ?? MODE.off
  if (data.mode === 'off' && data.keys.length === 0 && data.failures.length === 0) {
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
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
