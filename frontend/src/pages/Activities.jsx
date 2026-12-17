import { useEffect, useState } from 'react'
import { Activity, Search } from 'lucide-react'
import api, { getErrorMessage } from '../services/api'
import { EmptyState, ErrorState, LoadingState } from '../components/Primitives'

const fmtDate = (value) => new Date(value).toLocaleString([], { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' })

export default function Activities({ refreshKey }) {
  const [items, setItems] = useState([]); const [total, setTotal] = useState(0); const [offset, setOffset] = useState(0); const [query, setQuery] = useState(''); const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true); const [error, setError] = useState('')
  const load = async () => { setLoading(true); setError(''); try { const response = await api.get('/activities', { params: { search, limit: 100, offset } }); setItems((current) => offset ? [...current, ...response.data.items] : response.data.items); setTotal(response.data.total) } catch (e) { setError(getErrorMessage(e)) } finally { setLoading(false) } }
  useEffect(() => { load() }, [search, offset, refreshKey])
  const runSearch = (e) => { e.preventDefault(); setOffset(0); setSearch(query) }
  return <div className="page-content"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> SOURCE RECORDS</div><h1>Activity logs<span className="heading-period">.</span></h1><p className="page-subtitle">Original employee events retained as forensic evidence.</p></div><div className="record-count"><Activity size={15} />{total.toLocaleString()} records</div></div>
    <section className="panel list-panel"><div className="list-toolbar"><div className="toolbar-title"><strong>All activity</strong><span>Search by employee, file, or activity</span></div><form className="filter-search" onSubmit={runSearch}><Search size={15} /><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search records..." /><button type="submit">Search</button></form></div>
      {loading && !items.length ? <LoadingState label="Loading activity records" /> : error ? <ErrorState message={error} onRetry={load} /> : items.length ? <><div className="table-scroll"><table><thead><tr><th>TIME (UTC)</th><th>EMPLOYEE</th><th>ACTIVITY</th><th>FILE</th><th>SENSITIVITY</th><th>IP ADDRESS</th><th>RESULT</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}><td className="muted-cell nowrap">{fmtDate(item.timestamp)}</td><td><div className="employee-cell"><span className="mini-avatar">{item.employee_name?.split(' ').map((part) => part[0]).slice(0, 2).join('')}</span><div><strong>{item.employee_name}</strong><small>{item.employee_id} · {item.department}</small></div></div></td><td className="activity-name">{item.activity}</td><td className="file-name-cell">{item.file_name || '—'}</td><td><span className={`sensitivity sensitivity-${item.file_sensitivity.toLowerCase()}`}>{item.file_sensitivity}</span></td><td className="mono-cell">{item.ip_address}</td><td><span className={`result-pill result-${item.status.toLowerCase()}`}>{item.status}</span></td></tr>)}</tbody></table></div>{items.length < total && <div className="load-more-row"><span>Showing {items.length.toLocaleString()} of {total.toLocaleString()} records</span><button className="button button-secondary" disabled={loading} onClick={() => setOffset((current) => current + items.length)}>{loading ? 'Loading...' : 'Load more activity'}</button></div>}</> : <EmptyState title="No activity records" detail="Upload a CSV file to populate the evidence log." />}
    </section>
  </div>
}

