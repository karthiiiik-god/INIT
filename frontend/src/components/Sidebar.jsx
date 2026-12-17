import { Activity, ChevronLeft, ChevronRight, FileClock, FileUp, Fingerprint, LayoutDashboard, Mail, Search, Shield, ShieldAlert } from 'lucide-react'

const links = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'activities', label: 'Activity logs', icon: Activity },
  { id: 'upload', label: 'Upload evidence', icon: FileUp },
  { id: 'incidents', label: 'Detected incidents', icon: ShieldAlert },
  { id: 'investigations', label: 'Investigations', icon: FileClock },
  { id: 'email_security', label: 'Email security', icon: Mail },
  { id: 'phishing', label: 'Phishing analysis', icon: ShieldAlert },
  { id: 'email_investigations', label: 'Email investigations', icon: FileClock },
]

export default function Sidebar({ active, onNavigate, collapsed, onToggle }) {
  return (
    <aside className={`sidebar ${collapsed ? 'sidebar-collapsed' : ''}`}>
      <div className="brand-lockup">
        <div className="brand-mark"><Shield size={20} strokeWidth={2.1} /><Fingerprint className="brand-fingerprint" size={10} /></div>
        {!collapsed && <div><div className="brand-name">SHIELD<span className="brand-dot">.</span></div><div className="brand-caption">FORENSIC COMMAND</div></div>}
      </div>
      <div className="workspace-chip"><span className="workspace-pulse" />{!collapsed && <><span>Investigation workspace</span><ChevronRight size={14} /></>}</div>
      <div className="nav-caption">WORKSPACE</div>
      <nav className="side-nav" aria-label="Main navigation">
        {links.map(({ id, label, icon: Icon }) => (
          <button key={id} className={`nav-link ${active === id ? 'nav-link-active' : ''}`} onClick={() => onNavigate(id)} title={collapsed ? label : undefined}>
            <Icon size={18} strokeWidth={1.8} />{!collapsed && <span>{label}</span>}{id === 'incidents' && !collapsed && <span className="nav-tag">LIVE</span>}
          </button>
        ))}
      </nav>
      {!collapsed && <div className="sidebar-bottom">
        <div className="sidebar-tip"><div className="tip-icon"><Search size={15} /></div><div><strong>Evidence first</strong><p>Every alert links back to its source activity.</p></div></div>
        <div className="sidebar-footer"><span className="online-dot" />SYSTEM OPERATIONAL <span className="build-tag">v1.0</span></div>
      </div>}
      <button className="collapse-button" onClick={onToggle} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>{collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}</button>
    </aside>
  )
}

