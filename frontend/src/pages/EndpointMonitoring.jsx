import { useCallback, useEffect, useMemo, useState } from 'react'
import { Activity, AlertTriangle, Check, CircleDot, Laptop, Plus, RefreshCw, Search, ShieldAlert, Usb, Workflow } from 'lucide-react'
import api, { getErrorMessage } from '../services/api.js'
import { EmptyState, ErrorState, LoadingState, RiskBadge, StatusBadge } from '../components/Primitives.jsx'

const eventTypes = ['FILE_CREATE', 'FILE_MODIFY', 'FILE_DELETE', 'FILE_ACCESS', 'ACCESS_DENIED', 'FILE_SHARE', 'REMOVABLE_MEDIA', 'PROCESS_START']
const demoResources = ['Demo/QuarterlyForecast.xlsx', 'Demo/CustomerExport.csv', 'Demo/OfficePolicy.pdf', 'Demo/TeamHandbook.pdf']
const stamp = (value) => value ? new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'

export default function EndpointMonitoring({ user }) {
  const canManage = user.permissions?.includes('*') || user.permissions?.includes('device:manage')
  const canSimulate = user.permissions?.includes('*') || user.permissions?.includes('endpoint:simulate')
  const canManageAlerts = user.permissions?.includes('*') || user.permissions?.includes('security:alerts:manage')
  const canCheckIntegrity = user.permissions?.includes('*') || user.permissions?.includes('forensics:integrity:read')
  const [devices, setDevices] = useState([]); const [employees, setEmployees] = useState([]); const [sessions, setSessions] = useState([])
  const [classifications, setClassifications] = useState([])
  const [integrations, setIntegrations] = useState([])
  const [alerts, setAlerts] = useState([]); const [events, setEvents] = useState([]); const [shares, setShares] = useState([]); const [timeline, setTimeline] = useState([])
  const [employeeFilter, setEmployeeFilter] = useState(''); const [selectedDevice, setSelectedDevice] = useState(''); const [sessionId, setSessionId] = useState('')
  const [loading, setLoading] = useState(true); const [error, setError] = useState(''); const [notice, setNotice] = useState('')
  const [showCreateDevice, setShowCreateDevice] = useState(false); const [newDevice, setNewDevice] = useState({ employee_id: '', device_name: '', source_mode: 'SIMULATED' }); const [oneTimeToken, setOneTimeToken] = useState('')
  const [classificationForm, setClassificationForm] = useState({ resource_identifier: '', classification: 'INTERNAL', allowed_departments: '' })
  const [eventForm, setEventForm] = useState({ event_type: 'FILE_ACCESS', resource_identifier: demoResources[0], action: 'READ', sharing_destination: 'public link', permission_status: 'REQUIRES_APPROVAL' })
  const [alertNotes, setAlertNotes] = useState({}); const [timelineEmployee, setTimelineEmployee] = useState('')
  const [integrity, setIntegrity] = useState(null); const [checkingIntegrity, setCheckingIntegrity] = useState(false)
  const simulatedDevices = useMemo(() => devices.filter((device) => device.source_mode === 'SIMULATED' && device.status === 'ACTIVE'), [devices])
  const currentDevice = simulatedDevices.find((device) => device.id === selectedDevice)

  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const [deviceResult, sessionResult, alertResult, eventResult, shareResult] = await Promise.all([
        api.get('/endpoint/devices'), api.get('/endpoint/sessions', { params: { limit: 100 } }),
        api.get('/security/alerts', { params: { limit: 100 } }), api.get('/endpoint/events', { params: { limit: 100 } }),
        api.get('/sharing/events', { params: { limit: 100 } }),
      ])
      setDevices(deviceResult.data.items); setSessions(sessionResult.data.items); setAlerts(alertResult.data.items); setEvents(eventResult.data.items); setShares(shareResult.data.items)
      if (!selectedDevice && deviceResult.data.items.length) setSelectedDevice(deviceResult.data.items.find((item) => item.source_mode === 'SIMULATED' && item.status === 'ACTIVE')?.id || '')
      if (!timelineEmployee && deviceResult.data.items.length) setTimelineEmployee(deviceResult.data.items[0].employee_id)
      if (canManage) {
        const people = await api.get('/admin/employees', { params: { limit: 500 } })
        setEmployees(people.data.items)
        const resources = await api.get('/admin/classifications')
        setClassifications(resources.data.items)
        const integrationStatus = await api.get('/integrations/status')
        setIntegrations(integrationStatus.data.items)
      }
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setLoading(false) }
  }, [canManage, selectedDevice, timelineEmployee])

  useEffect(() => { load() }, [])
  useEffect(() => { setSessionId('') }, [selectedDevice])
  useEffect(() => {
    if (!sessionId && currentDevice) {
      const active = sessions.find((item) => item.device_id === currentDevice.id && item.status === 'ACTIVE')
      if (active) setSessionId(active.id)
    }
  }, [currentDevice, sessions, sessionId])

  async function createDevice(event) {
    event.preventDefault(); setNotice(''); setError('')
    try {
      const { data } = await api.post('/admin/devices', newDevice)
      setOneTimeToken(data.device_token); setNotice(`${data.device.device_name} is registered. Copy the device token now; it cannot be viewed again.`)
      if (data.device.source_mode === 'SIMULATED') setSelectedDevice(data.device.id)
      setNewDevice({ employee_id: '', device_name: '', source_mode: 'SIMULATED' }); setShowCreateDevice(false); await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function revoke(device) {
    setNotice(''); setError('')
    try { await api.post(`/admin/devices/${device.id}/revoke`); setNotice(`${device.device_name} has been revoked.`); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function saveClassification(event) {
    event.preventDefault(); setError(''); setNotice('')
    try {
      const { data } = await api.post('/admin/classifications', { ...classificationForm, allowed_departments: classificationForm.allowed_departments.split(',').map((item) => item.trim()).filter(Boolean) })
      setNotice(`Server classification saved for ${data.resource_identifier}.`)
      setClassificationForm({ resource_identifier: '', classification: 'INTERNAL', allowed_departments: '' })
      const resources = await api.get('/admin/classifications'); setClassifications(resources.data.items)
    } catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function sendEvent(eventType = eventForm.event_type) {
    if (!currentDevice || currentDevice.source_mode !== 'SIMULATED') { setError('Choose an active simulated device first.'); return }
    setError(''); setNotice('')
    let activeSession = sessionId
    try {
      if (!activeSession) {
        activeSession = crypto.randomUUID()
        await api.post('/simulated/events', {
          event_id: crypto.randomUUID(), employee_id: currentDevice.employee_id, device_id: currentDevice.id,
          session_id: activeSession, event_type: 'SESSION_LOGIN', resource_identifier: '', action: 'USER_SESSION_STARTED',
          event_timestamp: new Date().toISOString(), source: 'SIMULATED_UI', result: 'SUCCESS',
        })
        setSessionId(activeSession)
      }
      const event_type = eventType
      const share = event_type === 'FILE_SHARE'
      const action = event_type === 'FILE_CREATE' ? 'CREATED' : event_type === 'FILE_MODIFY' ? 'MODIFIED' : event_type === 'FILE_DELETE' ? 'DELETED' : event_type === 'ACCESS_DENIED' ? 'READ_ATTEMPT' : event_type === 'FILE_SHARE' ? 'SHARE' : event_type === 'REMOVABLE_MEDIA' ? 'CONNECTED' : event_type === 'PROCESS_START' ? 'STARTED' : eventForm.action
      const result = event_type === 'ACCESS_DENIED' ? 'DENIED' : event_type === 'REMOVABLE_MEDIA' ? 'CONNECTED' : 'SUCCESS'
      await api.post('/simulated/events', {
        event_id: crypto.randomUUID(), employee_id: currentDevice.employee_id, device_id: currentDevice.id,
        session_id: activeSession, event_type, resource_identifier: eventForm.resource_identifier,
        action, event_timestamp: new Date().toISOString(), source: 'SIMULATED_UI', result,
        ...(share ? { sharing_destination: eventForm.sharing_destination, permission_status: eventForm.permission_status } : {}),
      })
      setNotice(`${event_type.replaceAll('_', ' ').toLowerCase()} event recorded and evaluated by server rules.`)
      if (event_type === 'SESSION_LOGOUT') setSessionId('')
      await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function endSession() {
    if (!sessionId || !currentDevice) return
    try {
      await api.post('/simulated/events', { event_id: crypto.randomUUID(), employee_id: currentDevice.employee_id, device_id: currentDevice.id, session_id: sessionId, event_type: 'SESSION_LOGOUT', resource_identifier: '', action: 'USER_SESSION_ENDED', event_timestamp: new Date().toISOString(), source: 'SIMULATED_UI', result: 'SUCCESS' })
      setSessionId(''); setNotice('Simulated session ended.'); await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function loadTimeline(employeeId = timelineEmployee) {
    if (!employeeId) return
    setError('')
    try { const { data } = await api.get(`/forensics/timeline/${encodeURIComponent(employeeId)}`); setTimeline(data.items) }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function checkIntegrity() {
    setCheckingIntegrity(true); setError('')
    try { const { data } = await api.get('/forensics/integrity'); setIntegrity(data) }
    catch (failure) { setError(getErrorMessage(failure)) }
    finally { setCheckingIntegrity(false) }
  }

  async function updateAlert(alert, status) {
    try { await api.patch(`/security/alerts/${alert.id}/status`, { status }); setNotice(`Alert status updated to ${status.toLowerCase()}.`); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function addAlertNote(alert) {
    const note = (alertNotes[alert.id] || '').trim()
    if (!note) return
    try { await api.post(`/security/alerts/${alert.id}/notes`, { note }); setAlertNotes((current) => ({ ...current, [alert.id]: '' })); setNotice('Investigation note saved.'); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  if (loading && !devices.length) return <LoadingState label="Loading endpoint monitoring" />
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />ENDPOINT &amp; SESSION MONITORING</div><h1>Endpoint monitoring<span className="heading-period">.</span></h1><p className="page-subtitle">Review registered devices, authorized event telemetry, alerts, sharing activity, and employee sessions.</p></div><button className="button button-secondary" onClick={load}><RefreshCw size={14} />Refresh</button></div>
    <div className="endpoint-source-note"><CircleDot size={13} /><span>SIMULATED devices produce demonstration events. WINDOWS_AGENT devices report configured Windows metadata collectors. Each record shows its source mode.</span></div>
    {notice && <div className="identity-notice">{notice}{oneTimeToken && <div className="device-token-box"><span>ONE-TIME DEVICE TOKEN</span><code>{oneTimeToken}</code><button className="button button-secondary" onClick={() => navigator.clipboard?.writeText(oneTimeToken)}><Check size={13} />Copy</button><button className="text-button" onClick={() => setOneTimeToken('')}>Dismiss</button></div>}</div>}
    {error && <ErrorState message={error} onRetry={load} />}

    <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">MANAGED FLEET</span><h2>Registered devices</h2></div>{canManage && <button className="button button-primary" onClick={() => setShowCreateDevice((value) => !value)}><Plus size={14} />Register device</button>}</div>
      {showCreateDevice && canManage && <form className="panel device-create-form" onSubmit={createDevice}><label>Employee<select required value={newDevice.employee_id} onChange={(event) => setNewDevice((state) => ({ ...state, employee_id: event.target.value }))}><option value="">Select managed identity</option>{employees.map((item) => <option key={item.employee_id} value={item.employee_id}>{item.full_name} · {item.employee_id}</option>)}</select></label><label>Device name<input required maxLength="160" value={newDevice.device_name} onChange={(event) => setNewDevice((state) => ({ ...state, device_name: event.target.value }))} placeholder="Finance laptop 01" /></label><label>Collection mode<select value={newDevice.source_mode} onChange={(event) => setNewDevice((state) => ({ ...state, source_mode: event.target.value }))}><option value="SIMULATED">SIMULATED</option><option value="WINDOWS_AGENT">WINDOWS_AGENT</option></select></label><button className="button button-primary">Register</button><p>For WINDOWS_AGENT, copy the one-time token and use the setup instructions in the repository documentation.</p></form>}
      <section className="panel endpoint-table-panel">
        {loading && <LoadingState label="Refreshing devices" />}
        {!loading && !devices.length && <EmptyState title="No managed devices" detail="Register a simulated device to start the demo, or register an authorized Windows agent device." />}
        {!loading && devices.length > 0 && <div className="table-scroll"><table><thead><tr><th>DEVICE</th><th>EMPLOYEE</th><th>MODE</th><th>STATUS</th><th>LAST SEEN</th><th>{canManage ? 'ACTIONS' : ''}</th></tr></thead><tbody>{devices.map((device) => <tr key={device.id}><td><div className="identity-person"><strong><Laptop size={13} />{device.device_name}</strong><small>{device.id}</small></div></td><td><div className="identity-person"><strong>{device.employee_name}</strong><small>{device.employee_id}</small></div></td><td><span className={`source-mode ${device.source_mode.toLowerCase()}`}>{device.source_mode}</span></td><td><span className="identity-status active">{device.status}</span></td><td>{stamp(device.last_seen_at)}</td><td>{canManage && <button className="text-button danger-link" onClick={() => revoke(device)}>Revoke</button>}</td></tr>)}</tbody></table></div>}
      </section>
    </section>

    {canSimulate && <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">CONTROLLED PROTOTYPE</span><h2>Simulate endpoint events</h2></div><span className="source-mode simulated">SIMULATED DATA</span></div>
      <div className="panel endpoint-sim-panel"><div className="simulation-toolbar"><label>Simulated device<select value={selectedDevice} onChange={(event) => setSelectedDevice(event.target.value)}><option value="">Select device</option>{simulatedDevices.map((item) => <option key={item.id} value={item.id}>{item.device_name} · {item.employee_name}</option>)}</select></label><div className="session-controls">{sessionId ? <><span><i className="online-dot" />Session active</span><button className="button button-secondary" type="button" onClick={endSession}>End session</button></> : <span>Session starts with the next simulated event.</span>}</div></div>
        <form className="simulation-form" onSubmit={(event) => { event.preventDefault(); sendEvent() }}><label>Event type<select value={eventForm.event_type} onChange={(event) => setEventForm((current) => ({ ...current, event_type: event.target.value }))}>{eventTypes.map((item) => <option key={item}>{item}</option>)}</select></label><label>Resource identifier<select value={eventForm.resource_identifier} onChange={(event) => setEventForm((current) => ({ ...current, resource_identifier: event.target.value }))}>{(classifications.length ? classifications.map((item) => item.resource_identifier) : demoResources).map((item) => <option key={item}>{item}</option>)}</select></label>{['FILE_ACCESS', 'FILE_CREATE'].includes(eventForm.event_type) && <label>Action<select value={eventForm.action} onChange={(event) => setEventForm((current) => ({ ...current, action: event.target.value }))}><option>READ</option><option>DOWNLOAD</option><option>OPEN</option><option>PREVIEW</option></select></label>}{eventForm.event_type === 'FILE_SHARE' && <><label>Sharing destination<input required value={eventForm.sharing_destination} onChange={(event) => setEventForm((current) => ({ ...current, sharing_destination: event.target.value }))} placeholder="public link or recipient domain" /></label><label>Permission status<select value={eventForm.permission_status} onChange={(event) => setEventForm((current) => ({ ...current, permission_status: event.target.value }))}><option>REQUIRES_APPROVAL</option><option>ALLOWED</option><option>DENIED</option></select></label></>}<button className="button button-primary" disabled={!selectedDevice}><Activity size={14} />Record simulated event</button></form>
        <p className="endpoint-muted">The server resolves file classification from its managed resource map. It ignores client-supplied severity and derives alert score and explanation from stored evidence.</p>
      </div>
    </section>}

    {canManage && <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">SERVER POLICY</span><h2>Resource classifications</h2></div></div><div className="endpoint-policy-grid"><form className="panel resource-policy-form" onSubmit={saveClassification}><label>Resource identifier<input required value={classificationForm.resource_identifier} onChange={(event) => setClassificationForm((current) => ({ ...current, resource_identifier: event.target.value }))} placeholder="C:\\CompanyData\\Finance\\Forecast.xlsx" /></label><label>Classification<select value={classificationForm.classification} onChange={(event) => setClassificationForm((current) => ({ ...current, classification: event.target.value }))}>{['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL', 'RESTRICTED'].map((item) => <option key={item}>{item}</option>)}</select></label><label>Allowed departments (comma separated)<input value={classificationForm.allowed_departments} onChange={(event) => setClassificationForm((current) => ({ ...current, allowed_departments: event.target.value }))} placeholder="Finance, Legal" /><small>Leave empty if this resource has no department restriction.</small></label><button className="button button-primary">Save classification</button></form><div className="panel resource-policy-list">{classifications.map((item) => <div key={item.resource_identifier}><span>{item.resource_identifier}<small>{item.is_demo ? 'DEMO POLICY' : 'MANAGED POLICY'}{item.allowed_departments?.length ? ` · Allowed: ${item.allowed_departments.join(', ')}` : ''}</small></span><b className={`class-${item.classification.toLowerCase()}`}>{item.classification}</b></div>)}</div></div><p className="endpoint-muted">Agents send resource identifiers. The server resolves classification from this table; it ignores labels sent in event payloads.</p></section>}

    <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">SERVER-DERIVED DETECTIONS</span><h2>Security alerts</h2></div><span className="record-count"><ShieldAlert size={14} />{alerts.length} alerts</span></div>
      <div className="panel endpoint-table-panel">{alerts.length ? <div className="table-scroll"><table><thead><tr><th>ALERT / EXPLANATION</th><th>EMPLOYEE</th><th>RISK</th><th>STATUS</th><th>TIME (UTC)</th></tr></thead><tbody>{alerts.map((alert) => <tr key={alert.id}><td><div className="endpoint-alert-copy"><strong>{alert.title}</strong><small>{alert.explanation}</small><code>{alert.alert_type} · evidence {alert.evidence?.length || 0}</code></div></td><td>{alert.employee_name}<small className="endpoint-subcell">{alert.employee_id}</small></td><td><RiskBadge level={alert.severity} /><small className="endpoint-subcell">{alert.risk_score}/100</small></td><td>{canManageAlerts ? <select className="endpoint-status-select" value={alert.status} onChange={(event) => updateAlert(alert, event.target.value)}>{['OPEN', 'UNDER INVESTIGATION', 'RESOLVED', 'FALSE POSITIVE'].map((item) => <option key={item}>{item}</option>)}</select> : <StatusBadge status={alert.status} />}</td><td className="nowrap">{stamp(alert.created_at)}</td></tr>)}</tbody></table></div> : <EmptyState title="No endpoint alerts yet" detail="Alerts appear when the server detection rules find a configured pattern in endpoint or authentication evidence." />}</div>
      {canManageAlerts && alerts.slice(0, 5).map((alert) => <form key={alert.id} className="endpoint-note-row" onSubmit={(event) => { event.preventDefault(); addAlertNote(alert) }}><strong>{alert.title}</strong><input value={alertNotes[alert.id] || ''} onChange={(event) => setAlertNotes((current) => ({ ...current, [alert.id]: event.target.value }))} placeholder="Add an investigation note" maxLength="4000" /><button className="button button-secondary" disabled={!(alertNotes[alert.id] || '').trim()}>Save note</button></form>)}
    </section>

    <div className="endpoint-lower-grid"><section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">SESSION ATTRIBUTION</span><h2>Employee sessions</h2></div></div><div className="panel endpoint-table-panel">{sessions.length ? <div className="table-scroll"><table><thead><tr><th>EMPLOYEE / DEVICE</th><th>STARTED</th><th>ENDED</th><th>STATE</th><th>SOURCE</th></tr></thead><tbody>{sessions.map((session) => <tr key={session.id}><td>{devices.find((item) => item.id === session.device_id)?.employee_name || session.employee_id}<small className="endpoint-subcell">{devices.find((item) => item.id === session.device_id)?.device_name || session.device_id}</small></td><td>{stamp(session.started_at)}</td><td>{stamp(session.ended_at)}</td><td><StatusBadge status={session.status} /></td><td>{session.source_mode}<small className="endpoint-subcell">{session.provenance}</small></td></tr>)}</tbody></table></div> : <EmptyState title="No endpoint sessions" detail="Session events link endpoint telemetry into forensic timelines." />}</div></section>
      <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">FORENSIC REVIEW</span><h2>Employee timeline</h2></div></div><div className="panel timeline-query-panel"><label>Employee<select value={timelineEmployee} onChange={(event) => setTimelineEmployee(event.target.value)}><option value="">Select employee</option>{[...new Map(devices.map((item) => [item.employee_id, item])).values()].map((item) => <option key={item.employee_id} value={item.employee_id}>{item.employee_name} · {item.employee_id}</option>)}</select></label><button className="button button-secondary" onClick={() => loadTimeline()} disabled={!timelineEmployee}><Search size={13} />Load timeline</button></div><div className="panel timeline-list-panel">{timeline.length ? timeline.slice(0, 30).map((item, index) => <article key={`${item.evidence_ref}-${index}`} className="forensic-event"><span className="forensic-rail"><i /></span><div><div><strong>{item.kind.replaceAll('_', ' ')}</strong><time>{stamp(item.timestamp)}</time></div><p>{item.action} · {item.resource_identifier || 'No resource'}</p><small>{item.source_mode} · {item.evidence_ref}</small></div></article>) : <EmptyState title="Choose an employee" detail="Timeline entries combine authentication history, uploaded activity evidence, endpoint events, and server alerts." />}</div></section></div>

    <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">FILE ACTIVITY</span><h2>Latest endpoint events</h2></div><span className="record-count"><Activity size={14} />{events.length} events</span></div><div className="panel endpoint-table-panel">{events.length ? <div className="table-scroll"><table><thead><tr><th>EVENT</th><th>EMPLOYEE / DEVICE</th><th>RESOURCE</th><th>ACTION / RESULT</th><th>SOURCE</th><th>TIME (UTC)</th></tr></thead><tbody>{events.map((item) => <tr key={item.event_id}><td>{item.event_type.replaceAll('_', ' ')}</td><td>{devices.find((device) => device.id === item.device_id)?.employee_name || item.employee_id}<small className="endpoint-subcell">{devices.find((device) => device.id === item.device_id)?.device_name || item.device_id}</small></td><td>{item.resource_identifier || '—'}</td><td>{item.action} · {item.result}</td><td>{item.source_mode}<small className="endpoint-subcell">{item.source}</small></td><td className="nowrap">{stamp(item.event_timestamp)}</td></tr>)}</tbody></table></div> : <EmptyState title="No endpoint events" detail="Registered Windows agents and simulated device events appear here with their source and timestamp." />}</div></section>
    <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">FILE SHARING</span><h2>Recorded sharing activity</h2></div><span className="record-count"><Workflow size={14} />{shares.length} events</span></div><div className="panel endpoint-table-panel">{shares.length ? <div className="table-scroll"><table><thead><tr><th>FILE / CLASSIFICATION</th><th>EMPLOYEE</th><th>DESTINATION</th><th>PERMISSION</th><th>RESULT</th><th>TIME</th></tr></thead><tbody>{shares.map((share) => <tr key={share.event_id}><td><div className="identity-person"><strong>{share.resource_identifier}</strong><small>{share.file_classification}</small></div></td><td>{share.employee_id}</td><td>{share.sharing_destination}<small className="endpoint-subcell">{share.destination_type}</small></td><td>{share.permission_status}</td><td>{share.result}</td><td>{stamp(share.event_timestamp)}</td></tr>)}</tbody></table></div> : <EmptyState title="No sharing events" detail="The prototype records simulated share events. Real Windows share, USB, email, Microsoft 365, SharePoint, and OneDrive connectors are documented integration points." />}</div></section>
    {canManage && <section className="endpoint-section"><div className="endpoint-section-heading"><div><span className="panel-kicker">INTEGRATION STATUS</span><h2>Prototype and future data sources</h2></div></div><div className="integration-status-grid">{integrations.map((item) => <article key={item.name} className="panel integration-status-card"><div><strong>{item.name}</strong><span className={`integration-state ${item.state.toLowerCase()}`}>{item.state.replaceAll('_', ' ')}</span></div><small>{item.data_mode.replaceAll('_', ' ')}</small><p>{item.detail}</p></article>)}</div></section>}
    {canCheckIntegrity && <section className="panel integrity-check-panel"><div><span className="panel-kicker">FORENSIC EVIDENCE CHECK</span><strong>{integrity ? (integrity.valid ? `Integrity chain valid · ${integrity.checked_events} events checked` : `Integrity mismatch · ${integrity.first_invalid_event_id}`) : 'Endpoint events have a sequential SHA-256 integrity chain.'}</strong><small>Detects evidence or chain changes inside SHIELD. This is tamper-evident storage, not external WORM storage.</small></div><button className="button button-secondary" onClick={checkIntegrity} disabled={checkingIntegrity}>{checkingIntegrity ? 'Checking…' : 'Check integrity'}</button></section>}
    <div className="dashboard-disclaimer"><AlertTriangle size={14} /><span>Configured folder notifications report names and actions without file contents. Windows Security file-access events require audit policy and SACL configuration. This agent does not detect every transfer made by Windows applications.</span><Usb size={14} /></div>
  </div>
}
