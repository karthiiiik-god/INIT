import { lazy, Suspense, useEffect, useState } from 'react'
import Header from './components/Header.jsx'
import IncidentDrawer from './components/IncidentDrawer.jsx'
import { LoadingState } from './components/Primitives.jsx'
import Sidebar from './components/Sidebar.jsx'

const Activities = lazy(() => import('./pages/Activities.jsx'))
const Dashboard = lazy(() => import('./pages/Dashboard.jsx'))
const Incidents = lazy(() => import('./pages/Incidents.jsx'))
const Upload = lazy(() => import('./pages/Upload.jsx'))

const pageTitles = { dashboard: 'Dashboard', activities: 'Activity logs', upload: 'Upload evidence', incidents: 'Detected incidents', investigations: 'Investigations' }

export default function App() {
  const [page, setPage] = useState('dashboard'); const [refreshKey, setRefreshKey] = useState(0)
  const [selectedIncident, setSelectedIncident] = useState(null); const [sidebarCollapsed, setSidebarCollapsed] = useState(false); const [mobileOpen, setMobileOpen] = useState(false)
  useEffect(() => { window.scrollTo(0, 0) }, [page])
  const navigate = (next) => { setPage(next); setMobileOpen(false) }
  const updated = () => setRefreshKey((value) => value + 1)
  return <div className="app-shell">
    <Sidebar active={page} onNavigate={navigate} collapsed={sidebarCollapsed} onToggle={() => setSidebarCollapsed((value) => !value)} />
    {mobileOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
    <div className={`app-main ${sidebarCollapsed ? 'main-expanded' : ''}`}><Header title={pageTitles[page]} onMenu={() => setMobileOpen((value) => !value)} onNavigate={navigate} /><main><Suspense fallback={<LoadingState label="Opening workspace" />}>
      {page === 'dashboard' && <Dashboard refreshKey={refreshKey} onNavigate={navigate} onOpenIncident={setSelectedIncident} />}
      {page === 'activities' && <Activities refreshKey={refreshKey} />}
      {page === 'upload' && <Upload onComplete={updated} />}
      {page === 'incidents' && <Incidents refreshKey={refreshKey} onOpenIncident={setSelectedIncident} />}
      {page === 'investigations' && <Incidents refreshKey={refreshKey} investigationOnly onOpenIncident={setSelectedIncident} />}
    </Suspense></main><footer className="app-footer"><span>SHIELD <i>·</i> DIGITAL FORENSIC INVESTIGATION SYSTEM</span><span>CHECKPOINT 01 <i>·</i> IDENTIFY &amp; INVESTIGATE</span></footer></div>
    {selectedIncident && <IncidentDrawer incidentId={selectedIncident} onClose={() => setSelectedIncident(null)} onUpdated={updated} />}
    <div className={`sidebar-mobile ${mobileOpen ? 'sidebar-mobile-open' : ''}`}><Sidebar active={page} onNavigate={navigate} collapsed={false} onToggle={() => setMobileOpen(false)} /></div>
  </div>
}

