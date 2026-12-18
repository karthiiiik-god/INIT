import { useEffect, useState } from 'react'
import { AlertTriangle, RefreshCw, Share2 } from 'lucide-react'
import api, { getErrorMessage } from '../services/api.js'
import { EmptyState, ErrorState, LoadingState, RiskBadge } from '../components/Primitives.jsx'

const stamp = (value) => value ? new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'

export default function FileSharing({ user }) {
  const [items, setItems] = useState([]); const [loading, setLoading] = useState(true); const [error, setError] = useState('')
  const load = async () => { setLoading(true); setError(''); try { const { data } = await api.get('/sharing/events'); setItems(data.items) } catch (failure) { setError(getErrorMessage(failure)) } finally { setLoading(false) } }
  useEffect(() => { load() }, [])
  return <div className="page-content"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />FILE SHARING MONITORING</div><h1>Recorded sharing events<span className="heading-period">.</span></h1><p className="page-subtitle">Review sharing destinations, resource classification, permission status, and source provenance.</p></div><button className="button button-secondary" onClick={load}><RefreshCw size={14} />Refresh</button></div>
    {error && <ErrorState message={error} onRetry={load} />}
    <div className="endpoint-source-note"><Share2 size={13} /><span>Source: simulated sharing activity. Finance role can read these reports. Security investigations and notes are available to Security Admins and Investigators.</span></div>
    <section className="panel endpoint-table-panel sharing-page-table">{loading ? <LoadingState label="Loading file sharing events" /> : items.length ? <div className="table-scroll"><table><thead><tr><th>RESOURCE / CLASSIFICATION</th><th>EMPLOYEE</th><th>DESTINATION</th><th>PERMISSION</th><th>RESULT</th><th>SOURCE</th><th>TIME (UTC)</th></tr></thead><tbody>{items.map((row) => <tr key={row.event_id}><td><div className="identity-person"><strong>{row.resource_identifier}</strong><small>{row.file_classification}</small></div></td><td>{row.employee_id}</td><td><div className="activity-cell"><strong>{row.sharing_destination}</strong><small>{row.destination_type}</small></div></td><td>{row.permission_status}</td><td>{row.result === 'DENIED' ? <RiskBadge level="HIGH" /> : row.result}</td><td>{row.source_mode}</td><td className="nowrap">{stamp(row.event_timestamp)}</td></tr>)}</tbody></table></div> : <EmptyState title="No sharing events recorded" detail="The prototype records simulated file-sharing activity. Real integrations need the corresponding Windows share, USB, email, Microsoft 365, SharePoint, or OneDrive audit source." />}</section>
    <div className="dashboard-disclaimer"><AlertTriangle size={14} /><span>Destination classification is checked against SHIELD's configured trusted company domains. Unknown resource classifications are not treated as verified sensitivity labels.</span></div>
  </div>
}
