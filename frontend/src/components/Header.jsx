import { Bell, ChevronDown, Command, Menu, Search } from 'lucide-react'

export default function Header({ onMenu, onNavigate, title }) {
  return (
    <header className="topbar">
      <button className="mobile-menu icon-button" onClick={onMenu} aria-label="Open navigation"><Menu size={18} /></button>
      <div className="breadcrumbs"><span>SHIELD</span><span className="crumb-slash">/</span><strong>{title}</strong></div>
      <div className="topbar-actions">
        <button className="top-search" onClick={() => onNavigate('incidents')}><Search size={15} /><span>Search investigations</span><kbd><Command size={11} /> K</kbd></button>
        <button className="icon-button notification-button" aria-label="Open incident queue" onClick={() => onNavigate('incidents')} title="Open incident queue"><Bell size={17} /><i /></button>
        <div className="profile-divider" />
        <div className="profile-button"><span className="avatar">IN</span><span className="profile-name">Investigator</span></div>
      </div>
    </header>
  )
}

