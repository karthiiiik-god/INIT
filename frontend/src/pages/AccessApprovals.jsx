import { useCallback, useEffect, useState } from 'react'
import { Check, Clipboard, RefreshCw, ShieldCheck, X } from 'lucide-react'
import api, { getErrorMessage } from '../services/api.js'
import { EmptyState, ErrorState, LoadingState } from '../components/Primitives.jsx'

export default function AccessApprovals() {
  const [requests, setRequests] = useState([])
  const [devices, setDevices] = useState([])
  const [sessions, setSessions] = useState([])
  const [sectionLoading, setSectionLoading] = useState({ requests: true, devices: true, sessions: true })
  const [sectionErrors, setSectionErrors] = useState({ requests: '', devices: '', sessions: '' })
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [issuedToken, setIssuedToken] = useState('')
  const [busyId, setBusyId] = useState('')

  const loadSection = useCallback(async (section, endpoint, setItems) => {
    setSectionLoading((current) => ({ ...current, [section]: true }))
    setSectionErrors((current) => ({ ...current, [section]: '' }))
    try {
      const { data } = await api.get(endpoint)
      setItems(data.items)
    } catch (failure) {
      setSectionErrors((current) => ({ ...current, [section]: getErrorMessage(failure) }))
    } finally {
      setSectionLoading((current) => ({ ...current, [section]: false }))
    }
  }, [])
  const load = useCallback(async () => {
    setError('')
    await Promise.all([
      loadSection('requests', '/admin/access-requests', setRequests),
      loadSection('devices', '/admin/devices', setDevices),
      loadSection('sessions', '/admin/sessions', setSessions),
    ])
  }, [loadSection])
  useEffect(() => { load() }, [load])

  async function decideRequest(item, decision) {
    setBusyId(item.id); setNotice(''); setError('')
    try {
      await api.patch(`/admin/access-requests/${item.id}`, { decision, reason: `ADMIN_${decision}` })
      setNotice(`${item.employee_id} access request ${decision.toLowerCase()}.`); await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusyId('') }
  }

  async function decideDevice(item, decision) {
    setBusyId(item.id); setNotice(''); setError(''); setIssuedToken('')
    try {
      if (decision === 'APPROVE') {
        const { data } = await api.post(`/admin/devices/${item.id}/approve`)
        if (data.device_token) setIssuedToken(data.device_token)
        setNotice(data.device_token ? 'Device approved. Copy its one-time agent token now.' : 'Browser device approved. The employee can sign in again.')
      } else {
        await api.post(`/admin/devices/${item.id}/reject`, { reason: 'ADMIN_REJECTED' })
        setNotice('Device request rejected.')
      }
      await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusyId('') }
  }

  async function revokeSession(item) {
    setBusyId(item.id); setNotice(''); setError('')
    try { await api.post(`/admin/sessions/${item.id}/revoke`); setNotice(`${item.employee_name}'s session was revoked.`); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusyId('') }
  }

  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />ADMIN REVIEW</div><h1>Access approvals</h1><p className="page-subtitle">Review verified employee requests, browser devices, Windows agent enrollments, and active sessions.</p></div><button className="button button-secondary" onClick={load} disabled={Object.values(sectionLoading).some(Boolean)}><RefreshCw size={14} />Refresh</button></div>
    {notice && <div className="identity-notice">{notice}</div>}
    {error && <ErrorState message={error} onRetry={load} />}
    {issuedToken && <section className="panel identity-form-panel approval-token"><div className="panel-heading"><div><span className="panel-kicker">ONE-TIME DEVICE CREDENTIAL</span><h2>Copy this token now</h2></div><ShieldCheck size={18} /></div><p>It will not be shown again. Configure the approved Windows agent with this value.</p><div className="device-token-output"><code>{issuedToken}</code><button className="button button-secondary" onClick={() => navigator.clipboard?.writeText(issuedToken)}><Clipboard size={13} />Copy</button></div></section>}
      <section className="panel table-panel approval-section"><div className="panel-heading table-panel-heading"><div><span className="panel-kicker">VERIFIED EMPLOYEE REQUESTS</span><h2>{requests.filter((item) => item.status === 'PENDING_APPROVAL').length} pending access requests</h2></div></div>
        {sectionLoading.requests ? <LoadingState label="Loading employee access requests" /> : sectionErrors.requests ? <ErrorState message={sectionErrors.requests} onRetry={() => loadSection('requests', '/admin/access-requests', setRequests)} /> : requests.length ? <div className="table-scroll"><table><thead><tr><th>EMPLOYEE</th><th>EMAIL</th><th>DEPARTMENT</th><th>STATUS</th><th>SUBMITTED</th><th>ACTION</th></tr></thead><tbody>{requests.map((item) => <tr key={item.id}><td><strong>{item.full_name}</strong><small className="endpoint-subcell">{item.employee_id}</small></td><td>{item.company_email}</td><td>{item.department}</td><td>{item.status.replaceAll('_', ' ')}</td><td>{new Date(item.submitted_at).toLocaleString()}</td><td>{item.status === 'PENDING_APPROVAL' ? <div className="approval-actions"><button className="text-button" disabled={!!busyId} onClick={() => decideRequest(item, 'APPROVED')}><Check size={13} />Approve</button><button className="text-button danger-text" disabled={!!busyId} onClick={() => decideRequest(item, 'REJECTED')}><X size={13} />Reject</button></div> : item.reviewed_by_employee_id ? `By ${item.reviewed_by_employee_id}` : '—'}</td></tr>)}</tbody></table></div> : <EmptyState title="No access requests" detail="This queue is for employees who used Request first-time access. Admin-created accounts do not appear here." />}
      </section>
      <section className="panel table-panel approval-section"><div className="panel-heading table-panel-heading"><div><span className="panel-kicker">DEVICE ENROLLMENT</span><h2>{devices.filter((item) => item.status === 'PENDING').length} pending device approvals</h2></div></div>
        {sectionLoading.devices ? <LoadingState label="Loading device approvals" /> : sectionErrors.devices ? <ErrorState message={sectionErrors.devices} onRetry={() => loadSection('devices', '/admin/devices', setDevices)} /> : devices.length ? <div className="table-scroll"><table><thead><tr><th>DEVICE</th><th>EMPLOYEE</th><th>TYPE</th><th>STATUS</th><th>LAST SYNC</th><th>ACTION</th></tr></thead><tbody>{devices.map((item) => <tr key={item.id}><td><strong>{item.device_name}</strong><small className="endpoint-subcell">{item.id}</small></td><td>{item.employee_name}<small className="endpoint-subcell">{item.employee_id}</small></td><td>{item.source_mode}</td><td>{item.status}</td><td>{item.last_sync_at ? new Date(item.last_sync_at).toLocaleString() : 'Never'}</td><td>{item.status === 'PENDING' ? <div className="approval-actions"><button className="text-button" disabled={!!busyId} onClick={() => decideDevice(item, 'APPROVE')}><Check size={13} />Approve</button><button className="text-button danger-text" disabled={!!busyId} onClick={() => decideDevice(item, 'REJECT')}><X size={13} />Reject</button></div> : item.health}</td></tr>)}</tbody></table></div> : <EmptyState title="No pending devices" detail="After an employee verifies their sign-in code on a new browser, their BROWSER device appears here as PENDING. Approve it here, then ask them to sign in again." />}
      </section>
      <section className="panel table-panel approval-section"><div className="panel-heading table-panel-heading"><div><span className="panel-kicker">SESSION MANAGEMENT</span><h2>{sessions.length} active sessions</h2></div></div>
        {sectionLoading.sessions ? <LoadingState label="Loading active sessions" /> : sectionErrors.sessions ? <ErrorState message={sectionErrors.sessions} onRetry={() => loadSection('sessions', '/admin/sessions', setSessions)} /> : sessions.length ? <div className="table-scroll"><table><thead><tr><th>EMPLOYEE</th><th>DEVICE</th><th>LAST SEEN</th><th>EXPIRES</th><th>ACTION</th></tr></thead><tbody>{sessions.map((item) => <tr key={item.id}><td><strong>{item.employee_name}</strong><small className="endpoint-subcell">{item.employee_id}</small></td><td>{item.device_name}</td><td>{new Date(item.last_seen_at).toLocaleString()}</td><td>{new Date(item.expires_at).toLocaleString()}</td><td><button className="text-button danger-text" disabled={!!busyId} onClick={() => revokeSession(item)}>Revoke session</button></td></tr>)}</tbody></table></div> : <EmptyState title="No active sessions" detail="Active employee browser sessions will be listed here." />}
      </section>
    <p className="identity-footnote">Approval decisions are written to the SHIELD authentication audit history. Disabled employees and revoked devices cannot use protected APIs.</p>
  </div>
}
