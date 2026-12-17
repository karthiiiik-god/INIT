import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, ArrowRight, BadgeAlert, Fingerprint, Mail, ShieldAlert, UsersRound } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import api, { getErrorMessage } from '../services/api'
import { EmptyState, ErrorState, LoadingState, MetricCard, RiskBadge, StatusBadge } from '../components/Primitives'

const riskColors = { CRITICAL: '#fb5a69', HIGH: '#f49a58', MEDIUM: '#f2ca65', LOW: '#52c99a' }
const fmt = (value) => new Intl.NumberFormat('en-US').format(value ?? 0)
const dateLabel = (value) => new Date(value).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return <div className="chart-tooltip"><span>{label}</span>{payload.map((item) => <div key={item.dataKey}><i style={{ background: item.color }} />{item.name}: <b>{fmt(item.value)}</b></div>)}</div>
}

export default function Dashboard({ refreshKey, onNavigate, onOpenIncident, onOpenEmail }) {
  const [stats, setStats] = useState(null)
  const [emailStats, setEmailStats] = useState(null)
  const [error, setError] = useState('')
  const [emailError, setEmailError] = useState('')
  const [loading, setLoading] = useState(true)
  const load = async () => {
    setLoading(true); setError('')
    const [activityResult, emailResult] = await Promise.allSettled([api.get('/dashboard/stats'), api.get('/email-dashboard/stats')])
    if (activityResult.status === 'fulfilled') setStats(activityResult.value.data)
    else setError(getErrorMessage(activityResult.reason))
    if (emailResult.status === 'fulfilled') { setEmailStats(emailResult.value.data); setEmailError('') }
    else setEmailError(getErrorMessage(emailResult.reason))
    setLoading(false)
  }
  useEffect(() => { load() }, [refreshKey])

  if (loading && !stats) return <LoadingState label="Loading workspace overview" />
  if (error && !stats) return <ErrorState message={error} onRetry={load} />
  const riskData = stats?.risk_distribution?.filter((item) => item.count > 0) || []
  const emailRiskData = emailStats?.risk_distribution?.filter((item) => item.count > 0) || []
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS CENTER</div><h1>Good morning, Investigator<span className="heading-period">.</span></h1><p className="page-subtitle">A live overview of employee activity and potential data exposure.</p></div><button className="button button-secondary" onClick={() => onNavigate('upload')}><Activity size={15} /> Analyze activity logs</button></div>
    {error && <div className="inline-warning">Some metrics may be out of date. {error}</div>}
    {emailError && <div className="inline-warning">Email metrics are unavailable. {emailError}</div>}
    <div className="metrics-grid">
      <MetricCard label="ACTIVITIES ANALYZED" value={fmt(stats?.total_activities)} icon={Activity} accent="blue" detail="Original records preserved" trend />
      <MetricCard label="POTENTIAL INCIDENTS" value={fmt(stats?.total_incidents)} icon={BadgeAlert} accent="purple" detail="Awaiting investigator review" trend />
      <MetricCard label="HIGH RISK" value={fmt(stats?.high_risk_incidents)} icon={AlertTriangle} accent="critical" detail="Critical + high severity" />
      <MetricCard label="MEDIUM RISK" value={fmt(stats?.medium_risk_incidents)} icon={UsersRound} accent="yellow" detail={`${fmt(stats?.employees_flagged)} employees flagged`} />
    </div>
    <div className="charts-grid">
      <section className="panel chart-panel"><div className="panel-heading"><div><div className="panel-kicker">ACTIVITY TELEMETRY</div><h2>Activity overview</h2></div><div className="chart-legend"><span><i className="legend-blue" />Activities</span><span><i className="legend-purple" />Incidents</span></div></div>
        <div className="chart-area">{stats?.activity_overview?.some((item) => item.activities || item.incidents) ? <ResponsiveContainer width="100%" height="100%"><AreaChart data={stats.activity_overview} margin={{ top: 12, right: 5, left: -18, bottom: 0 }}><defs><linearGradient id="activityGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#6487ff" stopOpacity={0.28} /><stop offset="95%" stopColor="#6487ff" stopOpacity={0} /></linearGradient><linearGradient id="incidentGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#aa7aff" stopOpacity={0.23} /><stop offset="95%" stopColor="#aa7aff" stopOpacity={0} /></linearGradient></defs><CartesianGrid stroke="#222938" vertical={false} /><XAxis dataKey="label" axisLine={false} tickLine={false} tick={{ fill: '#778197', fontSize: 11 }} dy={8} /><YAxis axisLine={false} tickLine={false} tick={{ fill: '#778197', fontSize: 10 }} allowDecimals={false} /><Tooltip content={<ChartTooltip />} /><Area type="monotone" dataKey="activities" name="Activities" stroke="#6487ff" strokeWidth={2} fill="url(#activityGradient)" /><Area type="monotone" dataKey="incidents" name="Incidents" stroke="#aa7aff" strokeWidth={2} fill="url(#incidentGradient)" /></AreaChart></ResponsiveContainer> : <EmptyState title="No recent activity" detail="Upload activity evidence to populate the trend chart." />}</div>
        <div className="chart-foot"><span><i className="online-dot" />Last 7 days</span><span>All times UTC</span></div>
      </section>
      <section className="panel risk-panel"><div className="panel-heading"><div><div className="panel-kicker">DETECTION BREAKDOWN</div><h2>Risk distribution</h2></div><button className="icon-button small-icon" onClick={() => onNavigate('incidents')} title="View incidents"><ArrowRight size={16} /></button></div>
        {riskData.length ? <><div className="donut-wrap"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={riskData} dataKey="count" nameKey="risk_level" innerRadius={66} outerRadius={87} paddingAngle={4} stroke="none" cornerRadius={5}>{riskData.map((entry) => <Cell key={entry.risk_level} fill={riskColors[entry.risk_level]} />)}</Pie><Tooltip formatter={(value, name) => [value, name]} contentStyle={{ background: '#141a28', border: '1px solid #2a3345', borderRadius: 10, color: '#e8edf9', fontSize: 12 }} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{fmt(stats?.total_incidents)}</strong><span>INCIDENTS</span></div></div><div className="risk-legend">{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => <div key={level}><span><i style={{ background: riskColors[level] }} />{level}</span><strong>{fmt(stats?.risk_distribution?.find((item) => item.risk_level === level)?.count)}</strong></div>)}</div></> : <div className="risk-empty"><EmptyState title="No incidents yet" detail="Detected risks will appear here." /></div>}
      </section>
    </div>
    <section className="panel table-panel"><div className="panel-heading table-panel-heading"><div><div className="panel-kicker">REQUIRES ATTENTION</div><h2>Recent potential incidents</h2></div><button className="text-button with-arrow" onClick={() => onNavigate('incidents')}>View all incidents <ArrowRight size={14} /></button></div>
      {stats?.recent_incidents?.length ? <div className="table-scroll"><table><thead><tr><th>INCIDENT</th><th>EMPLOYEE</th><th>ACTIVITY</th><th>RISK</th><th>STATUS</th><th>DETECTED</th><th /></tr></thead><tbody>{stats.recent_incidents.map((item) => <tr key={item.id} onClick={() => onOpenIncident(item.id)} className="clickable-row"><td><span className="incident-code">SH-{item.id.slice(0, 8).toUpperCase()}</span></td><td><div className="employee-cell"><span className="mini-avatar">{item.employee_name?.split(' ').map((part) => part[0]).slice(0, 2).join('')}</span><div><strong>{item.employee_name}</strong><small>{item.employee_id}</small></div></div></td><td><div className="activity-cell"><strong>{item.detection_type.replaceAll('_', ' ')}</strong><small>{item.file_name || item.activity}</small></div></td><td><RiskBadge level={item.risk_level} /></td><td><StatusBadge status={item.status} /></td><td className="muted-cell">{dateLabel(item.timestamp)}</td><td className="row-arrow"><ArrowRight size={15} /></td></tr>)}</tbody></table></div> : <EmptyState title="Clear for now" detail="No potential incidents have been detected. Upload a CSV to analyze activity." />}
    </section>
    <div className="email-dashboard-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> CHECKPOINT 02 · EMAIL THREAT MONITORING</div><h2>Email security overview</h2><p>Phishing and impersonation indicators from ingested email evidence.</p></div><button className="button button-secondary" onClick={() => onNavigate('email_security')}><Mail size={15} /> Open email security</button></div>
    <div className="metrics-grid email-dashboard-metrics">
      <MetricCard label="EMAILS ANALYZED" value={fmt(emailStats?.total_emails_analyzed)} icon={Mail} accent="blue" detail="Stored source evidence" />
      <MetricCard label="PHISHING INDICATORS" value={fmt(emailStats?.phishing_attempts_detected)} icon={ShieldAlert} accent="critical" detail="Potential phishing patterns" />
      <MetricCard label="IMPERSONATION FLAGS" value={fmt(emailStats?.impersonation_attempts)} icon={Fingerprint} accent="purple" detail="Sender identity mismatch" />
      <MetricCard label="SUSPICIOUS EMAILS" value={fmt(emailStats?.suspicious_emails)} icon={AlertTriangle} accent="yellow" detail={`${fmt(emailStats?.critical_email_threats)} critical review items`} />
    </div>
    <div className="charts-grid email-dashboard-charts">
      <section className="panel chart-panel"><div className="panel-heading"><div><div className="panel-kicker">EMAIL TELEMETRY</div><h2>Ingestion and detections</h2></div><div className="chart-legend"><span><i className="legend-blue" />Emails</span><span><i className="legend-purple" />Suspicious</span></div></div>
        <div className="chart-area">{emailStats?.email_trends?.some((item) => item.emails || item.suspicious || item.impersonations) ? <ResponsiveContainer width="100%" height="100%"><LineChart data={emailStats.email_trends} margin={{ top: 12, right: 5, left: -18, bottom: 0 }}><CartesianGrid stroke="#222938" vertical={false} /><XAxis dataKey="label" axisLine={false} tickLine={false} tick={{ fill: '#778197', fontSize: 11 }} dy={8} /><YAxis axisLine={false} tickLine={false} tick={{ fill: '#778197', fontSize: 10 }} allowDecimals={false} /><Tooltip content={<ChartTooltip />} /><Line type="monotone" dataKey="emails" name="Emails" stroke="#6487ff" strokeWidth={2} dot={false} /><Line type="monotone" dataKey="suspicious" name="Suspicious" stroke="#aa7aff" strokeWidth={2} dot={false} /><Line type="monotone" dataKey="impersonations" name="Impersonations" stroke="#f2a15a" strokeWidth={2} dot={false} /></LineChart></ResponsiveContainer> : <EmptyState title="No email history yet" detail="Upload .eml, .txt, or .csv evidence to populate this chart." />}</div><div className="chart-foot"><span><i className="online-dot" />Last 7 days</span><span>Upload time · UTC</span></div>
      </section>
      <section className="panel risk-panel"><div className="panel-heading"><div><div className="panel-kicker">EMAIL RISK BREAKDOWN</div><h2>Severity distribution</h2></div><button className="icon-button small-icon" onClick={() => onNavigate('phishing')} title="View phishing analysis"><ArrowRight size={16} /></button></div>
        {emailRiskData.length ? <><div className="donut-wrap"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={emailRiskData} dataKey="count" nameKey="severity" innerRadius={66} outerRadius={87} paddingAngle={4} stroke="none" cornerRadius={5}>{emailRiskData.map((entry) => <Cell key={entry.severity} fill={riskColors[entry.severity]} />)}</Pie><Tooltip formatter={(value, name) => [value, name]} contentStyle={{ background: '#141a28', border: '1px solid #2a3345', borderRadius: 10, color: '#e8edf9', fontSize: 12 }} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{fmt(emailStats?.suspicious_emails)}</strong><span>SUSPICIOUS</span></div></div><div className="risk-legend">{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => <div key={level}><span><i style={{ background: riskColors[level] }} />{level}</span><strong>{fmt(emailStats?.risk_distribution?.find((item) => item.severity === level)?.count)}</strong></div>)}</div></> : <div className="risk-empty"><EmptyState title="No email evidence yet" detail="Email risk levels will appear after analysis." /></div>}
      </section>
    </div>
    <div className="charts-grid email-lower-grid">
      <section className="panel table-panel"><div className="panel-heading table-panel-heading"><div><div className="panel-kicker">REQUIRES ATTENTION</div><h2>Recent email alerts</h2></div><button className="text-button with-arrow" onClick={() => onNavigate('phishing')}>View phishing analysis <ArrowRight size={14} /></button></div>
        {emailStats?.recent_email_alerts?.length ? <div className="table-scroll"><table><thead><tr><th>SUBJECT / SENDER</th><th>CLASSIFICATION</th><th>RISK</th><th>STATUS</th><th /></tr></thead><tbody>{emailStats.recent_email_alerts.map((item) => <tr key={item.id} className="clickable-row" onClick={() => onOpenEmail(item.id)}><td><div className="email-subject-cell"><strong>{item.subject || '(no subject)'}</strong><small>{item.sender_email || '(missing sender)'}</small></div></td><td><span className="detection-label">{item.threat_classification}</span></td><td><RiskBadge level={item.severity} /></td><td><StatusBadge status={item.status} /></td><td className="row-arrow"><ArrowRight size={15} /></td></tr>)}</tbody></table></div> : <EmptyState title="No email alerts yet" detail="Suspicious email records will appear here after analysis." />}
      </section>
      <section className="panel top-senders-panel"><div className="panel-heading"><div><div className="panel-kicker">SENDER REVIEW</div><h2>Top suspicious senders</h2></div></div>{emailStats?.top_suspicious_senders?.length ? <div className="top-sender-list">{emailStats.top_suspicious_senders.map((item) => <div key={item.sender_email}><span className="sender-avatar"><Mail size={13} /></span><div><strong>{item.sender_email}</strong><small>{item.total_emails} messages reviewed</small></div><b>{item.suspicious_count}</b></div>)}</div> : <EmptyState title="No sender patterns yet" detail="Upload email evidence to compare sender activity." />}</section>
    </div>
    <div className="dashboard-disclaimer"><AlertTriangle size={14} /><span>Detections are potential security incidents. Review evidence before drawing conclusions.</span></div>
  </div>
}

