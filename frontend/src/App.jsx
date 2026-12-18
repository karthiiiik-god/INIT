import { lazy, Suspense, useEffect, useState } from 'react'
import Header from './components/Header.jsx'
import IncidentDrawer from './components/IncidentDrawer.jsx'
import EmailInvestigationDrawer from './components/EmailInvestigationDrawer.jsx'
import { LoadingState } from './components/Primitives.jsx'
import Sidebar from './components/Sidebar.jsx'
import api from './services/api.js'
import { ChangePassword, Login } from './pages/Login.jsx'
import Employees, { EmployeeHome } from './pages/Employees.jsx'
import EndpointMonitoring from './pages/EndpointMonitoring.jsx'
import FileSharing from './pages/FileSharing.jsx'
import AccessApprovals from './pages/AccessApprovals.jsx'
import './email.css'

const Activities = lazy(() => import('./pages/Activities.jsx'))
const Dashboard = lazy(() => import('./pages/Dashboard.jsx'))
const Incidents = lazy(() => import('./pages/Incidents.jsx'))
const Upload = lazy(() => import('./pages/Upload.jsx'))
const EmailSecurity = lazy(() => import('./pages/EmailSecurity.jsx'))

const pageTitles = { dashboard: 'Dashboard', activities: 'Activity logs', upload: 'Upload evidence', incidents: 'Detected incidents', investigations: 'Investigations', email_security: 'Email security', phishing: 'Phishing analysis', email_investigations: 'Email investigations', employees: 'Employee identities', endpoint_monitoring: 'Endpoint monitoring', sharing: 'File sharing', access_approvals: 'Access approvals' }

export default function App() {
  const [page, setPage] = useState('dashboard'); const [refreshKey, setRefreshKey] = useState(0)
  const [selectedIncident, setSelectedIncident] = useState(null); const [selectedEmail, setSelectedEmail] = useState(null); const [sidebarCollapsed, setSidebarCollapsed] = useState(false); const [mobileOpen, setMobileOpen] = useState(false)
  const [authUser, setAuthUser] = useState(null); const [authLoading, setAuthLoading] = useState(true)
  const [sessionMessage, setSessionMessage] = useState('')
  useEffect(() => { api.get('/auth/me').then(({ data }) => { setAuthUser(data.user); setPage(homePage(data.user)) }).catch(() => setAuthUser(null)).finally(() => setAuthLoading(false)) }, [])
  useEffect(() => {
    const handleExpiredSession = () => {
      setAuthUser(null); setPage('dashboard'); setSelectedIncident(null); setSelectedEmail(null)
      setSessionMessage('Your SHIELD session expired. Sign in again to continue.')
    }
    window.addEventListener('shield:session-expired', handleExpiredSession)
    return () => window.removeEventListener('shield:session-expired', handleExpiredSession)
  }, [])
  useEffect(() => { window.scrollTo(0, 0) }, [page])
  const navigate = (next) => { setPage(next); setMobileOpen(false) }
  const updated = () => setRefreshKey((value) => value + 1)
  const signedIn = (user) => { setSessionMessage(''); setAuthUser(user); setPage(homePage(user)) }
  const signOut = async () => { try { await api.post('/auth/logout') } catch {} setAuthUser(null); setPage('dashboard'); setSelectedIncident(null); setSelectedEmail(null) }
  if (authLoading) return <div className="auth-screen"><div className="auth-loading">Loading SHIELD session…</div></div>
  if (!authUser) return <Login onAuthenticated={signedIn} sessionMessage={sessionMessage} />
  if (authUser.must_change_password) return <ChangePassword onDone={() => { setAuthUser(null); setPage('dashboard') }} />
  return <div className="app-shell">
    <Sidebar active={page} onNavigate={navigate} collapsed={sidebarCollapsed} onToggle={() => setSidebarCollapsed((value) => !value)} user={authUser} />
    {mobileOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
    <div className={`app-main ${sidebarCollapsed ? 'main-expanded' : ''}`}><Header title={pageTitles[page]} onMenu={() => setMobileOpen((value) => !value)} onNavigate={navigate} onLogout={signOut} user={authUser} /><main><Suspense fallback={<LoadingState label="Opening workspace" />}>
      {page === 'dashboard' && hasPermission(authUser, 'dashboard:read') && <Dashboard refreshKey={refreshKey} onNavigate={navigate} onOpenIncident={setSelectedIncident} onOpenEmail={setSelectedEmail} user={authUser} />}
      {page === 'activities' && hasPermission(authUser, 'activity:read') && <Activities refreshKey={refreshKey} />}
      {page === 'upload' && hasPermission(authUser, 'activity:upload') && <Upload onComplete={updated} />}
      {page === 'incidents' && hasPermission(authUser, 'incident:read') && <Incidents refreshKey={refreshKey} onOpenIncident={setSelectedIncident} />}
      {page === 'investigations' && hasPermission(authUser, 'incident:read') && <Incidents refreshKey={refreshKey} investigationOnly onOpenIncident={setSelectedIncident} />}
      {page === 'email_security' && hasPermission(authUser, 'email:read') && <EmailSecurity mode="all" refreshKey={refreshKey} onOpenEmail={setSelectedEmail} onComplete={updated} user={authUser} />}
      {page === 'phishing' && hasPermission(authUser, 'email:read') && <EmailSecurity mode="phishing" refreshKey={refreshKey} onOpenEmail={setSelectedEmail} onComplete={updated} user={authUser} />}
      {page === 'email_investigations' && hasPermission(authUser, 'email:read') && <EmailSecurity mode="investigations" refreshKey={refreshKey} onOpenEmail={setSelectedEmail} onComplete={updated} user={authUser} />}
      {page === 'employees' && hasPermission(authUser, 'identity:read') && <Employees user={authUser} />}
      {page === 'access_approvals' && hasPermission(authUser, 'identity:requests:manage') && <AccessApprovals />}
      {page === 'endpoint_monitoring' && hasPermission(authUser, 'endpoint:read') && <EndpointMonitoring user={authUser} />}
      {page === 'sharing' && hasAnyPermission(authUser, ['sharing:read', 'sharing:finance:read']) && <FileSharing user={authUser} />}
      {page === 'dashboard' && !hasPermission(authUser, 'dashboard:read') && <EmployeeHome user={authUser} />}
    </Suspense></main><footer className="app-footer"><span>SHIELD <i>·</i> CENTRALIZED IDENTITY &amp; FORENSICS</span><span>SIMULATED COMPANY IDENTITY · NOT WINDOWS DOMAIN AUTH</span></footer></div>
    {selectedIncident && <IncidentDrawer incidentId={selectedIncident} onClose={() => setSelectedIncident(null)} onUpdated={updated} />}
    {selectedEmail && <EmailInvestigationDrawer emailId={selectedEmail} onClose={() => setSelectedEmail(null)} onUpdated={updated} />}
    <div className={`sidebar-mobile ${mobileOpen ? 'sidebar-mobile-open' : ''}`}><Sidebar active={page} onNavigate={navigate} collapsed={false} onToggle={() => setMobileOpen(false)} user={authUser} /></div>
  </div>
}

function hasPermission(user, permission) { return user?.permissions?.includes('*') || user?.permissions?.includes(permission) }
function hasAnyPermission(user, permissions) { return user?.permissions?.includes('*') || permissions.some((permission) => user?.permissions?.includes(permission)) }
function homePage(user) { return hasPermission(user, 'dashboard:read') ? 'dashboard' : hasPermission(user, 'identity:read') ? 'employees' : 'dashboard' }

