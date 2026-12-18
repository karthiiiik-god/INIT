import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Plus, RefreshCw, UserRoundPlus } from 'lucide-react'
import api, { getErrorMessage } from '../services/api.js'
import { EmptyState, ErrorState, LoadingState } from '../components/Primitives.jsx'

const ROLES = ['SECURITY_ADMIN', 'INVESTIGATOR', 'HR', 'FINANCE', 'EMPLOYEE']

export default function Employees({ user }) {
  const canManage = ['SUPER_ADMIN', 'SECURITY_ADMIN'].includes(user.role)
  const [items, setItems] = useState([]); const [loading, setLoading] = useState(true); const [error, setError] = useState('')
  const [formOpen, setFormOpen] = useState(false); const [saving, setSaving] = useState(false); const [notice, setNotice] = useState('')
  const [form, setForm] = useState({ employee_id: '', full_name: '', company_email: '', department: '', designation: '', assigned_role: 'EMPLOYEE', temporary_password: '' })
  const [roleDrafts, setRoleDrafts] = useState({}); const [resetOpen, setResetOpen] = useState(''); const [resetPassword, setResetPassword] = useState('')

  const load = useCallback(async () => {
    setLoading(true); setError('')
    try { const { data } = await api.get('/admin/employees'); setItems(data.items) }
    catch (failure) { setError(getErrorMessage(failure)) }
    finally { setLoading(false) }
  }, [])
  useEffect(() => { load() }, [load])

  function updateForm(event) { setForm((current) => ({ ...current, [event.target.name]: event.target.value })) }

  async function createEmployee(event) {
    event.preventDefault(); setSaving(true); setNotice(''); setError('')
    try {
      await api.post('/admin/employees', form)
      setNotice('Employee account created. They must set a new password at first sign-in.')
      setForm({ employee_id: '', full_name: '', company_email: '', department: '', designation: '', assigned_role: 'EMPLOYEE', temporary_password: '' })
      setFormOpen(false); await load()
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setSaving(false) }
  }

  async function saveRole(employee, assigned_role) {
    setNotice(''); setError('')
    try { await api.patch(`/admin/employees/${encodeURIComponent(employee.employee_id)}/role`, { assigned_role }); setNotice(`Updated ${employee.full_name}'s role.`); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function toggleStatus(employee) {
    setNotice(''); setError('')
    const account_status = employee.account_status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE'
    try { await api.patch(`/admin/employees/${encodeURIComponent(employee.employee_id)}/status`, { account_status }); setNotice(`${employee.full_name}'s account is ${account_status.toLowerCase()}.`); await load() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  async function reset(employee) {
    setNotice(''); setError('')
    try { await api.post(`/admin/employees/${encodeURIComponent(employee.employee_id)}/password-reset`, { temporary_password: resetPassword }); setNotice(`Temporary password set for ${employee.full_name}; they must change it after sign-in.`); setResetOpen(''); setResetPassword('') }
    catch (failure) { setError(getErrorMessage(failure)) }
  }

  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />IDENTITY &amp; ACCESS</div><h1>Employee identities</h1><p className="page-subtitle">SHIELD-managed accounts, roles, and access status.</p></div>{canManage && <button className="button button-primary" onClick={() => setFormOpen((open) => !open)}><Plus size={14} />Register employee</button>}</div>
    {notice && <div className="identity-notice">{notice}</div>}
    {error && <ErrorState message={error} onRetry={load} />}
    {formOpen && canManage && <section className="panel identity-form-panel"><div className="panel-heading"><div><span className="panel-kicker">NEW MANAGED ACCOUNT</span><h2>Register employee</h2></div><UserRoundPlus size={19} /></div>
      <form className="identity-form" onSubmit={createEmployee}>
        <label>Employee ID<input name="employee_id" required maxLength="80" value={form.employee_id} onChange={updateForm} /></label>
        <label>Full name<input name="full_name" required maxLength="200" value={form.full_name} onChange={updateForm} /></label>
        <label>Company email<input name="company_email" required type="email" value={form.company_email} onChange={updateForm} /></label>
        <label>Department<input name="department" required maxLength="120" value={form.department} onChange={updateForm} /></label>
        <label>Designation<input name="designation" maxLength="120" value={form.designation} onChange={updateForm} /></label>
        <label>Assigned role<select name="assigned_role" value={form.assigned_role} onChange={updateForm}>{ROLES.filter((role) => user.role === 'SUPER_ADMIN' || role !== 'SECURITY_ADMIN').map((role) => <option key={role}>{role}</option>)}</select></label>
        <label className="identity-form-wide">Temporary password<input name="temporary_password" required type="password" minLength="12" value={form.temporary_password} onChange={updateForm} /><small>At least 12 characters, with uppercase, lowercase, and a number.</small></label>
        <div className="identity-form-actions"><button className="button button-primary" disabled={saving}>{saving ? 'Creating…' : 'Create account'}</button><button type="button" className="button button-secondary" onClick={() => setFormOpen(false)}>Cancel</button></div>
      </form>
    </section>}
    <section className="panel table-panel identity-table-panel"><div className="panel-heading table-panel-heading"><div><span className="panel-kicker">MANAGED DIRECTORY</span><h2>{items.length} employee accounts</h2></div><button className="icon-button" onClick={load} aria-label="Refresh employees"><RefreshCw size={15} /></button></div>
      {loading ? <LoadingState label="Loading employee accounts" /> : items.length === 0 ? <EmptyState title="No managed accounts yet" detail="Register employees here. CSV activity identities remain separate." /> : <div className="table-scroll"><table><thead><tr><th>EMPLOYEE</th><th>DEPARTMENT</th><th>ROLE</th><th>STATUS</th><th>LAST SIGN-IN</th>{canManage && <th>ADMIN ACTIONS</th>}</tr></thead><tbody>{items.map((employee) => <tr key={employee.employee_id}><td><div className="identity-person"><strong>{employee.full_name}</strong><small>{employee.employee_id} · {employee.company_email}</small></div></td><td>{employee.department}</td><td>{canManage ? <div className="identity-role-edit"><select value={roleDrafts[employee.employee_id] ?? employee.assigned_role} onChange={(event) => setRoleDrafts((current) => ({ ...current, [employee.employee_id]: event.target.value }))}>{ROLES.filter((role) => user.role === 'SUPER_ADMIN' || !['SUPER_ADMIN', 'SECURITY_ADMIN'].includes(role)).map((role) => <option key={role}>{role}</option>)}</select><button className="text-button" disabled={(roleDrafts[employee.employee_id] ?? employee.assigned_role) === employee.assigned_role} onClick={() => saveRole(employee, roleDrafts[employee.employee_id])}>Save</button></div> : employee.assigned_role}</td><td><span className={`identity-status ${employee.account_status.toLowerCase()}`}>{employee.account_status}</span></td><td>{employee.last_login_at ? new Date(employee.last_login_at).toLocaleString() : 'Never'}</td>{canManage && <td><div className="identity-actions"><button className="text-button" onClick={() => toggleStatus(employee)}>{employee.account_status === 'ACTIVE' ? 'Suspend' : 'Reactivate'}</button><button className="text-button" onClick={() => { setResetOpen(resetOpen === employee.employee_id ? '' : employee.employee_id); setResetPassword('') }}><KeyRound size={12} />Reset password</button></div>{resetOpen === employee.employee_id && <form className="identity-reset" onSubmit={(event) => { event.preventDefault(); reset(employee) }}><input required minLength="12" type="password" value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} placeholder="Temporary password" /><button className="button button-secondary">Set</button></form>}</td>}</tr>)}</tbody></table></div>}
    </section>
    <p className="identity-footnote">These are simulated SHIELD identities. They are not Active Directory or Microsoft Entra accounts.</p>
  </div>
}

export function EmployeeHome({ user }) {
  const [devices, setDevices] = useState([]); const [deviceName, setDeviceName] = useState(''); const [notice, setNotice] = useState(''); const [error, setError] = useState('')
  const loadDevices = useCallback(async () => {
    try { const { data } = await api.get('/auth/employee/me'); setDevices(data.devices || []) }
    catch (failure) { setError(getErrorMessage(failure)) }
  }, [])
  useEffect(() => { loadDevices() }, [loadDevices])
  async function requestDevice(event) {
    event.preventDefault(); setNotice(''); setError('')
    try { await api.post('/employee/devices/request', { device_name: deviceName }); setDeviceName(''); setNotice('Device request sent for administrator approval.'); await loadDevices() }
    catch (failure) { setError(getErrorMessage(failure)) }
  }
  return <div className="page-content"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />MY SHIELD ACCOUNT</div><h1>Welcome, {user.full_name}</h1><p className="page-subtitle">Your simulated company identity and assigned SHIELD role.</p></div></div>
    <section className="panel employee-profile-panel"><div className="employee-profile-avatar">{user.full_name.split(' ').map((part) => part[0]).slice(0, 2).join('').toUpperCase()}</div><div><span className="panel-kicker">ACCOUNT PROFILE</span><h2>{user.full_name}</h2><p>{user.email}</p></div><div className="employee-profile-data"><div><span>EMPLOYEE ID</span><strong>{user.employee_id}</strong></div><div><span>DEPARTMENT</span><strong>{user.department}</strong></div><div><span>DESIGNATION</span><strong>{user.designation || '—'}</strong></div><div><span>ROLE</span><strong>{user.role}</strong></div></div></section>
    <section className="panel employee-device-request"><div className="panel-heading"><div><span className="panel-kicker">AUTHORIZED ENDPOINT ENROLLMENT</span><h2>My registered devices</h2></div></div>
      {notice && <div className="identity-notice">{notice}</div>}{error && <p className="auth-error">{error}</p>}
      <form className="device-request-form" onSubmit={requestDevice}><label>Windows computer name<input required maxLength="160" value={deviceName} onChange={(event) => setDeviceName(event.target.value)} placeholder="For example, FIN-LAPTOP-01" /></label><button className="button button-primary">Request Windows agent enrollment</button></form>
      {devices.length ? <div className="employee-device-list">{devices.map((device) => <div key={device.id}><strong>{device.device_name}</strong><span>{device.source_mode} · {device.status}</span><small>{device.last_seen_at ? `Last sync ${new Date(device.last_seen_at).toLocaleString()}` : 'No events received yet'}</small></div>)}</div> : <p className="identity-footnote">No devices registered. An administrator must approve the request before the Windows agent can send telemetry.</p>}
    </section>
    <div className="identity-footnote">SHIELD login is a prototype company identity. It does not sign you into Windows or a company domain.</div>
  </div>
}
