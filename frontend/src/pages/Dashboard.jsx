import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, ArrowRight, BadgeAlert, UsersRound } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import api, { getErrorMessage } from '../services/api'
import { EmptyState, ErrorState, LoadingState, MetricCard, RiskBadge, StatusBadge } from '../components/Primitives'

const riskColors = { CRITICAL: '#fb5a69', HIGH: '#f49a58', MEDIUM: '#f2ca65', LOW: '#52c99a' }
const fmt = (value) => new Intl.NumberFormat('en-US').format(value ?? 0)
const dateLabel = (value) => new Date(value).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return <div className="chart-tooltip"><span>{label}</span>{payload.map((item) => <div key={item.dataKey}><i style={{ background: item.color }} />{item.name}: <b>{fmt(item.value)}</b></div>)}</div>
}

export default function Dashboard({ refreshKey, onNavigate, onOpenIncident }) {
  const [stats, setStats] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const load = async () => {
    setLoading(true); setError('')
    try { const response = await api.get('/dashboard/stats'); setStats(response.data) }
    catch (e) { setError(getErrorMessage(e)) }
    finally { setLoading(false) }
  }
  useEffect(() => { load() }, [refreshKey])

  if (loading && !stats) return <LoadingState label="Loading workspace overview" />
  if (error && !stats) return <ErrorState message={error} onRetry={load} />
  const riskData = stats?.risk_distribution?.filter((item) => item.count > 0) || []
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS CENTER</div><h1>Good morning, Investigator<span className="heading-period">.</span></h1><p className="page-subtitle">A live overview of employee activity and potential data exposure.</p></div><button className="button button-secondary" onClick={() => onNavigate('upload')}><Activity size={15} /> Analyze activity logs</button></div>
    {error && <div className="inline-warning">Some metrics may be out of date. {error}</div>}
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
    <div className="dashboard-disclaimer"><AlertTriangle size={14} /><span>Detections are potential security incidents. Review evidence before drawing conclusions.</span></div>
  </div>
}

