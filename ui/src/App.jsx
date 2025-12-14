import { useEffect, useMemo, useRef, useState } from "react"
import { Search, RefreshCw, Copy, Shield, Globe, Link as LinkIcon, Network } from "lucide-react"

const API_BASE = ""

function clsx(...xs) {
  return xs.filter(Boolean).join(" ")
}

function pct(n, d) {
  if (!d) return "0%"
  return `${Math.round((n / d) * 100)}%`
}

function severityFromScore(score) {
  const s = Number(score || 0)
  if (s >= 90) return "critical"
  if (s >= 70) return "high"
  if (s >= 40) return "medium"
  return "low"
}

function sevBadge(sev) {
  const m = {
    critical: "bg-red-500/15 text-red-300 ring-1 ring-red-500/30",
    high: "bg-orange-500/15 text-orange-200 ring-1 ring-orange-500/30",
    medium: "bg-yellow-500/15 text-yellow-200 ring-1 ring-yellow-500/30",
    low: "bg-emerald-500/15 text-emerald-200 ring-1 ring-emerald-500/30",
  }
  return m[sev] || "bg-slate-500/15 text-slate-200 ring-1 ring-slate-500/30"
}

function typeIcon(t) {
  if (t === "domain") return <Globe className="h-4 w-4" />
  if (t === "ip") return <Network className="h-4 w-4" />
  if (t === "url") return <LinkIcon className="h-4 w-4" />
  return <Shield className="h-4 w-4" />
}

function kpiCard({ title, value, hint }) {
  return (
    <div className="rounded-2xl bg-white/5 ring-1 ring-white/10 p-4 shadow-sm">
      <div className="text-xs uppercase tracking-wider text-slate-300/80">{title}</div>
      <div className="mt-2 text-3xl font-semibold text-white">{value}</div>
      <div className="mt-1 text-xs text-slate-300/70">{hint}</div>
    </div>
  )
}

export default function App() {
  const [items, setItems] = useState([])
  const [meta, setMeta] = useState(null)
  const [stats, setStats] = useState(null)
  const [apiOk, setApiOk] = useState(false)
  const [lastOk, setLastOk] = useState(null)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState("")

  const [q, setQ] = useState("")
  const [type, setType] = useState("all")
  const [category, setCategory] = useState("all")
  const [confidence, setConfidence] = useState("all")
  const [minScore, setMinScore] = useState(0)
  const [activeOnly, setActiveOnly] = useState(false)
  const [sortKey, setSortKey] = useState("score")
  const [sortDir, setSortDir] = useState("desc")
  const [rows, setRows] = useState(25)
  const [page, setPage] = useState(1)

  const timer = useRef(null)

  async function fetchAll() {
    setLoading(true)
    setErr("")
    try {
      const h = await fetch(`${API_BASE}/api/stats`, { cache: "no-store" })
      if (!h.ok) throw new Error(`stats ${h.status}`)
      const s = await h.json()
      setStats(s)
      setMeta(s.meta || null)
      setApiOk(true)
      setLastOk(new Date().toISOString())

      const r = await fetch(`${API_BASE}/api/iocs`, { cache: "no-store" })
      if (!r.ok) throw new Error(`iocs ${r.status}`)
      const data = await r.json()
      setItems(Array.isArray(data.items) ? data.items : [])
    } catch (e) {
      setApiOk(false)
      setErr(String(e?.message || e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchAll()
    timer.current = setInterval(fetchAll, 30000)
    return () => {
      if (timer.current) clearInterval(timer.current)
    }
  }, [])

  const categories = useMemo(() => {
    const m = new Map()
    for (const it of items) {
      const c = (it.category || "unknown").toString()
      m.set(c, (m.get(c) || 0) + 1)
    }
    return Array.from(m.entries()).sort((a, b) => b[1] - a[1]).map(([c]) => c)
  }, [items])

  const confidences = useMemo(() => {
    const m = new Map()
    for (const it of items) {
      const c = (it.confidence || "unknown").toString()
      m.set(c, (m.get(c) || 0) + 1)
    }
    return Array.from(m.entries()).sort((a, b) => b[1] - a[1]).map(([c]) => c)
  }, [items])

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase()
    return items.filter((it) => {
      const t = (it.ioc_type || "").toLowerCase()
      const c = (it.category || "").toLowerCase()
      const conf = (it.confidence || "").toLowerCase()
      const score = Number(it.threat_score || 0)
      const act = Boolean(it.is_active)

      if (type !== "all" && t !== type) return false
      if (category !== "all" && c !== category) return false
      if (confidence !== "all" && conf !== confidence) return false
      if (activeOnly && !act) return false
      if (score < Number(minScore || 0)) return false

      if (!query) return true
      const hay = [
        it.ioc,
        it.normalized_ioc,
        it.category,
        it.confidence,
        Array.isArray(it.tags) ? it.tags.join(" ") : "",
        Array.isArray(it.sources) ? it.sources.join(" ") : "",
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()

      return hay.includes(query)
    })
  }, [items, q, type, category, confidence, activeOnly, minScore])

  const sorted = useMemo(() => {
    const dir = sortDir === "asc" ? 1 : -1
    const copy = [...filtered]
    copy.sort((a, b) => {
      if (sortKey === "score") return (Number(a.threat_score || 0) - Number(b.threat_score || 0)) * dir
      if (sortKey === "last") return (String(a.last_seen || "").localeCompare(String(b.last_seen || ""))) * dir
      if (sortKey === "type") return (String(a.ioc_type || "").localeCompare(String(b.ioc_type || ""))) * dir
      return String(a.ioc || "").localeCompare(String(b.ioc || "")) * dir
    })
    return copy
  }, [filtered, sortKey, sortDir])

  const total = sorted.length
  const pages = Math.max(1, Math.ceil(total / rows))
  const safePage = Math.min(Math.max(page, 1), pages)
  const slice = sorted.slice((safePage - 1) * rows, (safePage - 1) * rows + rows)

  useEffect(() => {
    setPage(1)
  }, [q, type, category, confidence, minScore, activeOnly, rows])

  const countDomains = stats?.by_type?.domain || 0
  const countIPs = stats?.by_type?.ip || 0
  const countURLs = stats?.by_type?.url || 0
  const countCritical = stats?.by_severity?.critical || 0
  const countHigh = stats?.by_severity?.high || 0

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(600px_circle_at_20%_10%,rgba(59,130,246,0.18),transparent_45%),radial-gradient(700px_circle_at_80%_20%,rgba(168,85,247,0.18),transparent_45%),radial-gradient(700px_circle_at_60%_90%,rgba(34,197,94,0.12),transparent_45%)]" />
      <div className="relative mx-auto max-w-7xl px-4 py-8">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full bg-white/5 px-3 py-1 text-xs ring-1 ring-white/10">
              <Shield className="h-4 w-4 text-slate-200" />
              <span className="text-slate-200">Threat Intelligence Suite</span>
              <span className="text-slate-400">•</span>
              <span className={clsx(apiOk ? "text-emerald-300" : "text-red-300")}>{apiOk ? "API: ok" : "API: down"}</span>
            </div>
            <h1 className="mt-3 text-2xl font-semibold tracking-tight text-white sm:text-3xl">Unified IOC Console</h1>
            <div className="mt-1 text-sm text-slate-300/80">
              Feed generated: <span className="text-slate-200">{meta?.generated_at || "-"}</span>
              <span className="text-slate-500"> • </span>
              Last OK: <span className="text-slate-200">{lastOk || "-"}</span>
            </div>
            {err ? <div className="mt-2 text-sm text-red-300">Error: {err}</div> : null}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={fetchAll}
              className={clsx(
                "inline-flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-medium ring-1 ring-white/10",
                "bg-white/5 hover:bg-white/10 transition",
                loading ? "opacity-60" : ""
              )}
            >
              <RefreshCw className={clsx("h-4 w-4", loading ? "animate-spin" : "")} />
              Refresh
            </button>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {kpiCard({ title: "Total IOCs", value: stats?.meta?.count ?? items.length, hint: `Filtered: ${filtered.length} (${pct(filtered.length, stats?.meta?.count ?? items.length)})` })}
          {kpiCard({ title: "Domains / IPs / URLs", value: `${countDomains} / ${countIPs} / ${countURLs}`, hint: "By IOC type" })}
          {kpiCard({ title: "High", value: countHigh, hint: "Score ≥ 70" })}
          {kpiCard({ title: "Critical", value: countCritical, hint: "Score ≥ 90" })}
        </div>

        <div className="mt-6 rounded-2xl bg-white/5 ring-1 ring-white/10 p-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-6">
            <div className="md:col-span-2">
              <label className="text-xs text-slate-300/80">Search</label>
              <div className="mt-1 flex items-center gap-2 rounded-xl bg-slate-950/40 px-3 py-2 ring-1 ring-white/10">
                <Search className="h-4 w-4 text-slate-300/70" />
                <input
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder="ioc, category, tag, source..."
                  className="w-full bg-transparent text-sm outline-none placeholder:text-slate-400/70"
                />
              </div>
            </div>

            <div>
              <label className="text-xs text-slate-300/80">Type</label>
              <select value={type} onChange={(e) => setType(e.target.value)} className="mt-1 w-full rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none">
                <option value="all">All</option>
                <option value="domain">domain</option>
                <option value="ip">ip</option>
                <option value="url">url</option>
                <option value="other">other</option>
              </select>
            </div>

            <div>
              <label className="text-xs text-slate-300/80">Category</label>
              <select value={category} onChange={(e) => setCategory(e.target.value)} className="mt-1 w-full rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none">
                <option value="all">All</option>
                {categories.map((c) => (
                  <option key={c} value={c.toLowerCase()}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-xs text-slate-300/80">Confidence</label>
              <select value={confidence} onChange={(e) => setConfidence(e.target.value)} className="mt-1 w-full rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none">
                <option value="all">All</option>
                {confidences.map((c) => (
                  <option key={c} value={c.toLowerCase()}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-xs text-slate-300/80">Minimum Score</label>
              <input
                type="number"
                value={minScore}
                min={0}
                max={100}
                onChange={(e) => setMinScore(e.target.value)}
                className="mt-1 w-full rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none"
              />
            </div>

            <div className="flex items-end justify-between gap-3">
              <div className="flex items-center gap-2">
                <input id="activeOnly" type="checkbox" checked={activeOnly} onChange={(e) => setActiveOnly(e.target.checked)} className="h-4 w-4 rounded border-white/10 bg-slate-950/40" />
                <label htmlFor="activeOnly" className="text-sm text-slate-200">
                  Active only
                </label>
              </div>
              <div className="flex items-center gap-2">
                <select value={rows} onChange={(e) => setRows(Number(e.target.value))} className="rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none">
                  <option value={10}>10</option>
                  <option value={25}>25</option>
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                </select>
                <select value={`${sortKey}:${sortDir}`} onChange={(e) => {
                  const [k, d] = e.target.value.split(":")
                  setSortKey(k)
                  setSortDir(d)
                }} className="rounded-xl bg-slate-950/40 px-3 py-2 text-sm ring-1 ring-white/10 outline-none">
                  <option value="score:desc">Score ↓</option>
                  <option value="score:asc">Score ↑</option>
                  <option value="last:desc">Last Seen ↓</option>
                  <option value="last:asc">Last Seen ↑</option>
                  <option value="type:asc">Type A→Z</option>
                  <option value="type:desc">Type Z→A</option>
                </select>
              </div>
            </div>
          </div>
        </div>

        <div className="mt-6 overflow-hidden rounded-2xl bg-white/5 ring-1 ring-white/10">
          <div className="flex items-center justify-between px-4 py-3">
            <div>
              <div className="text-sm font-semibold text-white">IOC Table</div>
              <div className="text-xs text-slate-300/80">Endpoint: GET /api/iocs • Auto-refresh: 30s</div>
            </div>
            <div className="text-xs text-slate-300/80">
              Page {safePage} / {pages} • Showing {total ? (safePage - 1) * rows + 1 : 0}–{Math.min(safePage * rows, total)} of {total}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-t border-white/10">
              <thead className="bg-slate-950/30">
                <tr className="text-left text-xs uppercase tracking-wider text-slate-300/70">
                  <th className="px-4 py-3">IOC</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Confidence</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Tags</th>
                  <th className="px-4 py-3">Last Seen</th>
                  <th className="px-4 py-3"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {slice.map((it, idx) => {
                  const sev = it.severity || severityFromScore(it.threat_score)
                  const sources = Array.isArray(it.sources) ? it.sources.join(", ") : (it.sources || "")
                  const tags = Array.isArray(it.tags) ? it.tags : []
                  return (
                    <tr key={`${it.normalized_ioc || it.ioc}-${idx}`} className="text-sm text-slate-200/90">
                      <td className="px-4 py-3">
                        <div className="font-medium text-white">{it.ioc}</div>
                        <div className="text-xs text-slate-300/70">{it.normalized_ioc}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="inline-flex items-center gap-2">
                          {typeIcon(it.ioc_type)}
                          <span className="text-slate-200">{it.ioc_type}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-semibold text-white">{it.threat_score}</td>
                      <td className="px-4 py-3">
                        <span className={clsx("inline-flex items-center rounded-full px-2.5 py-1 text-xs font-medium", sevBadge(sev))}>
                          {sev}
                        </span>
                      </td>
                      <td className="px-4 py-3">{it.category || "unknown"}</td>
                      <td className="px-4 py-3">{it.confidence || "unknown"}</td>
                      <td className="px-4 py-3 text-xs text-slate-200/80">{sources || "-"}</td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {tags.slice(0, 4).map((t) => (
                            <span key={t} className="rounded-full bg-white/5 px-2 py-0.5 text-xs text-slate-200 ring-1 ring-white/10">
                              {t}
                            </span>
                          ))}
                          {tags.length > 4 ? <span className="text-xs text-slate-300/70">+{tags.length - 4}</span> : null}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-200/80">{it.last_seen || "-"}</td>
                      <td className="px-4 py-3">
                        <button
                          className="inline-flex items-center gap-2 rounded-xl bg-white/5 px-3 py-2 text-xs font-medium text-white ring-1 ring-white/10 hover:bg-white/10"
                          onClick={async () => {
                            await navigator.clipboard.writeText(it.ioc || "")
                          }}
                        >
                          <Copy className="h-4 w-4" />
                          Copy
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between px-4 py-3">
            <div className="text-xs text-slate-300/80">
              {total ? `Showing ${Math.min((safePage - 1) * rows + 1, total)}–${Math.min(safePage * rows, total)} of ${total}` : "No results"}
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => setPage(1)} className="rounded-xl bg-white/5 px-3 py-2 text-xs ring-1 ring-white/10 hover:bg-white/10">First</button>
              <button onClick={() => setPage((p) => Math.max(1, p - 1))} className="rounded-xl bg-white/5 px-3 py-2 text-xs ring-1 ring-white/10 hover:bg-white/10">Prev</button>
              <button onClick={() => setPage((p) => Math.min(pages, p + 1))} className="rounded-xl bg-white/5 px-3 py-2 text-xs ring-1 ring-white/10 hover:bg-white/10">Next</button>
              <button onClick={() => setPage(pages)} className="rounded-xl bg-white/5 px-3 py-2 text-xs ring-1 ring-white/10 hover:bg-white/10">Last</button>
            </div>
          </div>
        </div>

        <div className="mt-6 text-xs text-slate-400/80">
          Tip:  `unified-ioc.local` 
        </div>
      </div>
    </div>
  )
}
