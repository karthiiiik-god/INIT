import { AlertCircle, ArrowDownRight, ArrowUpRight, CheckCircle2, LoaderCircle } from 'lucide-react'

export function RiskBadge({ level }) {
  return <span className={`risk-badge risk-${String(level || 'low').toLowerCase()}`}><i />{level || 'LOW'}</span>
}

export function StatusBadge({ status }) {
  return <span className={`status-badge status-${String(status || 'open').toLowerCase().replaceAll(' ', '-')}`}>{status || 'OPEN'}</span>
}

export function LoadingState({ label = 'Loading data' }) {
  return <div className="loading-state"><LoaderCircle className="spin" size={19} /><span>{label}</span></div>
}

export function ErrorState({ message, onRetry }) {
  return <div className="error-state"><AlertCircle size={18} /><div><strong>Unable to load data</strong><p>{message}</p>{onRetry && <button className="text-button" onClick={onRetry}>Try again</button>}</div></div>
}

export function EmptyState({ title, detail }) {
  return <div className="empty-state"><div className="empty-icon"><CheckCircle2 size={21} /></div><strong>{title}</strong><p>{detail}</p></div>
}

export function MetricCard({ label, value, icon: Icon, accent, detail, trend }) {
  return <article className={`metric-card metric-${accent}`}>
    <div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={17} /></span></div>
    <div className="metric-value-row"><strong>{value ?? '—'}</strong>{trend && <span className="metric-trend"><ArrowUpRight size={13} />Live</span>}</div>
    <div className="metric-bottom"><span>{detail}</span>{accent === 'critical' ? <ArrowDownRight size={14} /> : <span className="metric-dot" />}</div>
  </article>
}

