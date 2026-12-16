/** "Phone widget keys": read-only keys for the private stats widget
 *  (GET /api/v1/stats/widget). Admins create up to three, see each key once, and
 *  revoke them here. The server keeps only a hash and the short prefix shown below. */
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import api from '../../lib/api'

interface WidgetKey {
  id: string
  label: string
  prefix: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

const when = (iso: string | null) => (iso ? `${iso.slice(0, 16).replace('T', ' ')} UTC` : '—')

export function WidgetKeysPanel() {
  const qc = useQueryClient()
  const [label, setLabel] = useState('')
  const [shown, setShown] = useState<{ token: string; label: string } | null>(null)
  const [copied, setCopied] = useState(false)
  const list = useQuery<{ keys: WidgetKey[]; max_active: number }>({
    queryKey: ['admin-widget-keys'],
    queryFn: async () => (await api.get('/admin/stats-widget-keys')).data,
  })
  const create = useMutation({
    mutationFn: async (l: string) => (await api.post('/admin/stats-widget-keys', { label: l })).data as WidgetKey & { token: string },
    onSuccess: (d) => {
      setShown({ token: d.token, label: d.label })
      setCopied(false)
      setLabel('')
      void qc.invalidateQueries({ queryKey: ['admin-widget-keys'] })
    },
  })
  const revoke = useMutation({
    mutationFn: async (id: string) => (await api.delete(`/admin/stats-widget-keys/${id}`)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin-widget-keys'] }),
  })
  const keys = list.data?.keys || []
  const max = list.data?.max_active ?? 3
  const active = keys.filter((k) => !k.revoked_at).length
  const full = active >= max
  const copy = async () => {
    if (!shown) return
    try {
      await navigator.clipboard.writeText(shown.token)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  return (
    <section className="mt-10">
      <h2 className="text-lg font-bold">Phone widget keys</h2>
      <p className="mt-1 text-text-muted text-[13px] max-w-[72ch]">
        A key reads one thing: today's and this week's headline counts (checks, new plugin installs, claims, watches, MCP calls). No names, emails or tools. It cannot change anything.
      </p>
      <div className="glass rounded-2xl p-5 mt-4">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => { e.preventDefault(); if (label.trim() && !full) create.mutate(label.trim()) }}
        >
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Label, e.g. Kenne's phone" maxLength={60}
            aria-label="Key label"
            className="flex-1 min-w-[180px] bg-surface/60 border border-border rounded-lg px-2.5 py-1.5 text-[12.5px]" />
          <button type="submit" disabled={create.isPending || !label.trim() || full}
            className="text-[12.5px] font-semibold px-3 py-1.5 rounded-lg text-white bg-gradient-to-r from-primary to-primary-dark disabled:opacity-60">
            Create
          </button>
          <span className="text-[11.5px] text-text-muted tabular-nums">{active} of {max} active</span>
        </form>
        {full && <p className="mt-1.5 text-[12px] text-text-muted">You have {max} active keys. Revoke one to create another.</p>}
        {create.isError && <p className="mt-1.5 text-[12px] text-danger">Could not create the key.</p>}

        {shown && (
          <div className="mt-4 rounded-xl border border-primary/40 bg-primary/5 p-4" role="status">
            <p className="text-[13px] font-semibold">Key for “{shown.label}”</p>
            <p className="mt-1 text-[12.5px] text-text-muted">This key is shown once. Paste it into your widget, then close this.</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <code className="flex-1 min-w-0 break-all font-mono text-[12px] bg-surface/60 border border-border rounded-lg px-2.5 py-1.5 select-all">{shown.token}</code>
              <button type="button" onClick={() => { void copy() }}
                className="text-[12.5px] font-semibold px-3 py-1.5 rounded-lg border border-border text-text hover:border-primary">
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button type="button" onClick={() => { setShown(null); setCopied(false) }}
                className="text-[12.5px] font-semibold px-3 py-1.5 rounded-lg border border-border text-text-muted hover:text-text">
                Close
              </button>
            </div>
          </div>
        )}

        <div className="mt-4 overflow-x-auto">
          {keys.length ? (
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left font-mono text-[11px] uppercase tracking-wide text-text-muted/70">
                <th className="py-1.5 pr-3">Label</th><th className="py-1.5 pr-3">Key</th><th className="py-1.5 pr-3">Created</th><th className="py-1.5 pr-3">Last used</th><th className="py-1.5 pr-3" />
              </tr></thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id} className={`border-t border-border/40${k.revoked_at ? ' opacity-50' : ''}`}>
                    <td className="py-1.5 pr-3">{k.label}</td>
                    <td className="py-1.5 pr-3 font-mono">{k.prefix}…</td>
                    <td className="py-1.5 pr-3 tabular-nums text-text-muted">{when(k.created_at)}</td>
                    <td className="py-1.5 pr-3 tabular-nums text-text-muted">{when(k.last_used_at)}</td>
                    <td className="py-1.5 pr-3 text-right">
                      {k.revoked_at
                        ? <span className="text-[11.5px] text-text-muted">Revoked {k.revoked_at.slice(0, 10)}</span>
                        : <button type="button" disabled={revoke.isPending} onClick={() => revoke.mutate(k.id)}
                            className="text-[12px] font-semibold px-2.5 py-1 rounded-lg border border-border text-danger hover:border-danger disabled:opacity-60">
                            Revoke
                          </button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <p className="text-[12.5px] text-text-muted/70">{list.isLoading ? 'Loading…' : list.isError ? 'Could not load your keys.' : 'No keys yet.'}</p>}
          {revoke.isError && <p className="mt-1.5 text-[12px] text-danger">Could not revoke the key.</p>}
        </div>
      </div>
    </section>
  )
}
