import { useEffect, useState } from 'react'
import { ArrowRight, Download, Filter, Mail, Plus, Search, ShieldAlert, Trash2, Upload } from 'lucide-react'
import api, { getErrorMessage } from '../services/api'
import { EmptyState, ErrorState, LoadingState, RiskBadge, StatusBadge } from '../components/Primitives'

const STATUSES = ['OPEN', 'UNDER INVESTIGATION', 'RESOLVED', 'FALSE POSITIVE']
const dateLabel = (value) => value ? new Date(value).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—'

export default function EmailSecurity({ mode = 'all', refreshKey, onOpenEmail, onComplete, user }) {
  const [items, setItems] = useState([]); const [total, setTotal] = useState(0)
  const [queryInput, setQueryInput] = useState(''); const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState(''); const [threatType, setThreatType] = useState(''); const [status, setStatus] = useState('')
  const [loading, setLoading] = useState(true); const [error, setError] = useState('')
  const [files, setFiles] = useState([]); const [uploading, setUploading] = useState(false); const [uploadResult, setUploadResult] = useState(null)
  const [domains, setDomains] = useState([]); const [domain, setDomain] = useState(''); const [domainLabel, setDomainLabel] = useState(''); const [domainError, setDomainError] = useState('')
  const suspiciousOnly = mode !== 'all'
  const canManageDomains = user?.permissions?.includes('*') || user?.permissions?.includes('email:manage')

  const load = async () => {
    setLoading(true); setError('')
    try {
      const path = mode === 'investigations' ? '/email-investigations' : '/emails'
      const params = { search: search || undefined, severity: severity || undefined, threat_type: threatType || undefined, status: status || undefined, phishing_only: mode === 'phishing' || undefined, limit: 100 }
      const response = await api.get(path, { params })
      setItems(response.data.items || []); setTotal(response.data.total || 0)
    } catch (e) { setError(getErrorMessage(e)) } finally { setLoading(false) }
  }
  const loadDomains = async () => { try { const response = await api.get('/trusted-domains'); setDomains(response.data.items || []) } catch (e) { setDomainError(getErrorMessage(e)) } }
  useEffect(() => { load() }, [search, severity, threatType, status, refreshKey, mode])
  useEffect(() => { if (mode === 'all' && canManageDomains) loadDomains() }, [mode, canManageDomains])
  useEffect(() => { const timer = setTimeout(() => setSearch(queryInput.trim()), 250); return () => clearTimeout(timer) }, [queryInput])

  const uploadFiles = async (event) => {
    event.preventDefault(); if (!files.length || uploading) return
    const form = new FormData(); files.forEach((file) => form.append('files', file))
    setUploading(true); setUploadResult(null); setError('')
    try { const response = await api.post('/emails/upload', form); setUploadResult(response.data); setFiles([]); event.target.reset(); await load(); onComplete?.() }
    catch (e) { setError(getErrorMessage(e)) } finally { setUploading(false) }
  }
  const downloadSample = async () => {
    try { const response = await api.get('/emails/sample-dataset', { responseType: 'blob' }); const url = URL.createObjectURL(response.data); const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'shield_sample_emails.csv'; anchor.click(); URL.revokeObjectURL(url) }
    catch (e) { setError(getErrorMessage(e)) }
  }
  const addDomain = async (event) => {
    event.preventDefault(); setDomainError('')
    try { await api.post('/trusted-domains', { domain, label: domainLabel || 'Trusted company domain' }); setDomain(''); setDomainLabel(''); await loadDomains() }
    catch (e) { setDomainError(getErrorMessage(e)) }
  }
  const removeDomain = async (id) => { try { await api.delete(`/trusted-domains/${id}`); await loadDomains() } catch (e) { setDomainError(getErrorMessage(e)) } }

  const heading = mode === 'phishing' ? ['PHISHING REVIEW', 'Phishing analysis', 'Review messages with phishing indicators and inspect the rules behind each score.'] : mode === 'investigations' ? ['EMAIL CASE WORKBENCH', 'Email investigations', 'Track suspicious email cases, review evidence, and record investigation notes.'] : ['EMAIL THREAT MONITORING', 'Email security', 'Import email evidence, review static risk analysis, and manage trusted company domains.']
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> {heading[0]}</div><h1>{heading[1]}<span className="heading-period">.</span></h1><p className="page-subtitle">{heading[2]}</p></div><div className="record-count"><Mail size={15} />{total} {mode === 'investigations' ? 'cases' : 'messages'}</div></div>
    {error && <div className="inline-warning">{error}</div>}
    {mode === 'all' && <div className={`email-workspace-grid ${canManageDomains ? '' : 'email-workspace-single'}`}>
      <section className="panel email-upload-panel"><div className="email-panel-heading"><div><div className="panel-kicker">EVIDENCE INTAKE</div><h2>Analyze email files</h2></div><span className="email-icon-chip"><Upload size={16} /></span></div>
        <form onSubmit={uploadFiles} className="email-upload-form"><label className="email-file-picker"><Upload size={17} /><span>{files.length ? `${files.length} file${files.length === 1 ? '' : 's'} selected` : 'Choose .eml, .txt, or .csv files'}</span><input type="file" multiple accept=".eml,.txt,.csv,text/plain,text/csv,message/rfc822" onChange={(event) => setFiles(Array.from(event.target.files || []))} /></label><div className="email-upload-actions"><button className="button button-primary" type="submit" disabled={!files.length || uploading}>{uploading ? 'Analyzing…' : 'Analyze selected files'}</button><button className="text-button" type="button" onClick={downloadSample}><Download size={14} />Download sample CSV</button></div></form>
        <p className="email-safety-note">Files are limited to 10 MB each / 40 MB per batch. Links are not opened and attachments are not executed.</p>
        {uploadResult && <div className="email-upload-result"><strong>{uploadResult.summary}</strong><div>{uploadResult.duplicates_skipped} duplicates skipped · {uploadResult.invalid_files?.length || 0} invalid files · {uploadResult.invalid_records?.length || 0} invalid rows</div>{(uploadResult.invalid_files?.length || uploadResult.invalid_records?.length) > 0 && <details><summary>Review skipped items</summary>{[...(uploadResult.invalid_files || []), ...(uploadResult.invalid_records || [])].slice(0, 12).map((item, index) => <p key={index}>{item.filename} {item.row ? `row ${item.row}` : ''}: {item.error || item.issues?.join('; ')}</p>)}</details>}</div>}
      </section>
      {canManageDomains && <section className="panel trusted-panel"><div className="email-panel-heading"><div><div className="panel-kicker">SENDER CONTEXT</div><h2>Trusted domains</h2></div><span className="email-icon-chip purple"><ShieldAlert size={16} /></span></div>
        <p className="trusted-help">Used for sender and lookalike checks. Unknown domains alone are not treated as phishing.</p>
        <form className="trusted-form" onSubmit={addDomain}><input aria-label="Domain" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="company.example" required /><input aria-label="Domain label" value={domainLabel} onChange={(e) => setDomainLabel(e.target.value)} placeholder="Label (optional)" /><button className="icon-button small-icon" aria-label="Add trusted domain"><Plus size={16} /></button></form>
        {domainError && <p className="email-error-text">{domainError}</p>}
        <div className="trusted-domain-list">{domains.map((item) => <div key={item.id}><span><i />{item.domain}{item.is_demo && <small>DEMO</small>}</span><button className="icon-button small-icon" onClick={() => removeDomain(item.id)} title={`Remove ${item.domain}`} aria-label={`Remove ${item.domain}`}><Trash2 size={13} /></button></div>)}</div>
      </section>}
    </div>}
    <section className="panel list-panel email-list-panel"><div className="list-toolbar"><div className="toolbar-title"><strong>{mode === 'phishing' ? 'Messages with phishing indicators' : mode === 'investigations' ? 'Suspicious email cases' : 'Email evidence'}</strong><span>Search sender, subject, or recipient</span></div><div className="filters"><form className="filter-search" onSubmit={(e) => { e.preventDefault(); setSearch(queryInput.trim()) }}><Search size={15} /><input value={queryInput} onChange={(e) => setQueryInput(e.target.value)} placeholder="Search email evidence…" /><button type="submit">Search</button></form><label className="filter-select"><Filter size={14} /><select value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">All severity</option>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((item) => <option key={item}>{item}</option>)}</select></label><label className="filter-select"><select value={threatType} onChange={(e) => setThreatType(e.target.value)}><option value="">All threat types</option>{['Potential Phishing', 'Suspected Impersonation', 'Suspicious Email', 'Low-Risk Review', 'No significant indicators'].map((item) => <option key={item}>{item}</option>)}</select></label><label className="filter-select"><select value={status} onChange={(e) => setStatus(e.target.value)}><option value="">All statuses</option>{STATUSES.map((item) => <option key={item}>{item}</option>)}</select></label></div></div>
      {loading ? <LoadingState label="Loading email evidence" /> : error && !items.length ? <ErrorState message={error} onRetry={load} /> : items.length ? <div className="table-scroll"><table><thead><tr><th>EMAIL ID / SUBJECT</th><th>SENDER</th><th>RECIPIENT</th><th>THREAT TYPE</th><th>RISK / SEVERITY</th><th>MESSAGE TIME</th><th>STATUS</th><th /></tr></thead><tbody>{items.map((item) => <tr key={item.id} className="clickable-row" onClick={() => onOpenEmail(item.id)}><td><div className="email-subject-cell"><code>{item.id.slice(0, 8).toUpperCase()}</code><strong>{item.subject || '(no subject)'}</strong></div></td><td><div className="email-subject-cell"><strong>{item.sender_name || '(no display name)'}</strong><small>{item.sender_email || '(missing sender)'}</small></div></td><td><span className="email-table-recipient">{item.recipient_email || 'Not provided'}</span></td><td><span className="detection-label">{item.threat_classification}</span>{item.is_impersonation && <small className="email-flag">Impersonation</small>}</td><td><RiskBadge level={item.severity} /><span className="email-score">{item.risk_score}/100</span></td><td className="muted-cell nowrap">{dateLabel(item.email_timestamp || item.uploaded_at)}</td><td><StatusBadge status={item.status} /></td><td className="row-arrow"><ArrowRight size={15} /></td></tr>)}</tbody></table></div> : <EmptyState title={suspiciousOnly ? 'No suspicious emails found' : 'No email evidence yet'} detail={suspiciousOnly ? 'No messages match these filters. Upload sample email evidence from the Email Security page.' : 'Upload .eml, .txt, or .csv evidence, or download the sample CSV to begin.'} />}
    </section>
    <div className="dashboard-disclaimer"><ShieldAlert size={14} /><span>Risk scores prioritize review. Static indicators do not prove malicious intent; verify source evidence before drawing conclusions.</span></div>
  </div>
}
