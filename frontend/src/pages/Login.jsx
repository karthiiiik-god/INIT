import { useState } from 'react'
import { Fingerprint, KeyRound, Mail, Shield } from 'lucide-react'
import api, { getErrorMessage } from '../services/api.js'

export function Login({ onAuthenticated, sessionMessage = '' }) {
  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [mode, setMode] = useState('login')
  const [challenge, setChallenge] = useState(null)
  const [accessRequest, setAccessRequest] = useState({ employee_id: '', full_name: '', company_email: '', department: '', password: '' })
  const [requestId, setRequestId] = useState('')
  const [otp, setOtp] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  async function startLogin(event) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      const { data } = await api.post('/auth/login', { identifier, password })
      setChallenge({ ...data, kind: 'login' }); setOtp('')
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusy(false) }
  }

  async function startAccessRequest(event) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      const { data } = await api.post('/auth/access-requests', accessRequest)
      setRequestId(data.request_id); setChallenge({ ...data, kind: 'access' }); setOtp('')
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusy(false) }
  }

  async function verifyCode(event) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      if (challenge.kind === 'access') {
        const { data } = await api.post('/auth/access-requests/verify', { request_id: requestId, otp })
        setChallenge(null); setMode('login'); setRequestId(''); setOtp('')
        setAccessRequest({ employee_id: '', full_name: '', company_email: '', department: '', password: '' })
        setNotice(data.message)
      } else {
        const { data } = await api.post('/auth/verify-otp', { challenge_id: challenge.challenge_id, otp })
        if (data.access_pending) { setChallenge(null); setNotice(data.message) }
        else onAuthenticated(data.user)
      }
    } catch (failure) {
      if (challenge.kind === 'login' && failure?.response?.status === 409) {
        try {
          const { data } = await api.post('/auth/login', { identifier, password })
          setChallenge({ ...data, kind: 'login' }); setOtp('')
          setNotice('Current verification request loaded. Enter the newest six-digit code issued for this sign-in.')
          setError('')
        } catch (refreshFailure) { setError(getErrorMessage(refreshFailure)) }
      } else setError(getErrorMessage(failure))
    }
    finally { setBusy(false) }
  }

  async function resendCode() {
    setBusy(true); setError('')
    try {
      if (challenge.kind === 'access') {
        const { data } = await api.post(`/auth/access-requests/resend-otp?request_id=${encodeURIComponent(requestId)}`)
        setChallenge({ ...data, kind: 'access' })
      } else {
        const { data } = await api.post('/auth/resend-otp', { challenge_id: challenge.challenge_id })
        setChallenge({ ...data, kind: 'login' })
      }
      setOtp('')
    } catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusy(false) }
  }

  const deliveryHint = challenge?.delivery_method === 'DEVELOPMENT_MAILBOX'
    ? 'Enter the six-digit verification code issued for this sign-in.'
    : 'Check your company email for the one-time code.'

  return <div className="auth-screen"><section className="auth-card">
    <div className="auth-brand"><span><Shield size={22} /><Fingerprint size={11} /></span><div><strong>SHIELD</strong><small>SECURE INVESTIGATION WORKSPACE</small></div></div>
    <p className="auth-kicker">SHIELD ACCOUNT SIGN-IN</p>
    <h1>{challenge ? (challenge.kind === 'access' ? 'Verify your email' : 'Verify your sign-in') : mode === 'request' ? 'Request SHIELD access' : 'Sign in to SHIELD'}</h1>
    <p className="auth-intro">{challenge ? deliveryHint : mode === 'request' ? 'Request an account using your company identity. An administrator reviews verified requests.' : 'Use your SHIELD employee ID or company email and password.'}</p>
    {!challenge && mode === 'login' && <form className="auth-form" onSubmit={startLogin}>
      <label>Employee ID or company email<div className="auth-input"><Mail size={16} /><input required autoComplete="username" value={identifier} onChange={(event) => setIdentifier(event.target.value)} placeholder="name@company.com" /></div></label>
      <label>Password<div className="auth-input"><KeyRound size={16} /><input required type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Enter your password" /></div></label>
      <button className="button button-primary auth-submit" disabled={busy}>{busy ? 'Checking…' : 'Continue'}</button>
    </form>}
    {!challenge && mode === 'request' && <form className="auth-form" onSubmit={startAccessRequest}>
      <label>Employee ID<input required maxLength="80" value={accessRequest.employee_id} onChange={(event) => setAccessRequest({ ...accessRequest, employee_id: event.target.value })} /></label>
      <label>Full name<input required maxLength="200" value={accessRequest.full_name} onChange={(event) => setAccessRequest({ ...accessRequest, full_name: event.target.value })} /></label>
      <label>Company email<input required type="email" maxLength="320" value={accessRequest.company_email} onChange={(event) => setAccessRequest({ ...accessRequest, company_email: event.target.value })} /></label>
      <label>Department<input required maxLength="120" value={accessRequest.department} onChange={(event) => setAccessRequest({ ...accessRequest, department: event.target.value })} /></label>
      <label>Create password<input required type="password" minLength="12" value={accessRequest.password} onChange={(event) => setAccessRequest({ ...accessRequest, password: event.target.value })} /><small>At least 12 characters, with uppercase, lowercase, and a number.</small></label>
      <button className="button button-primary auth-submit" disabled={busy}>{busy ? 'Submitting…' : 'Send email verification'}</button>
      <button type="button" className="text-button auth-back" onClick={() => { setMode('login'); setError('') }}>Back to sign in</button>
    </form>}
    {challenge && <form className="auth-form" onSubmit={verifyCode}>
      <label>Six-digit verification code<div className="auth-input"><KeyRound size={16} /><input required inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" value={otp} onChange={(event) => setOtp(event.target.value.replace(/\D/g, '').slice(0, 6))} placeholder="000000" /></div></label>
      <button className="button button-primary auth-submit" disabled={busy || otp.length !== 6}>{busy ? 'Verifying…' : challenge.kind === 'access' ? 'Verify email and request approval' : 'Verify and sign in'}</button>
      <button type="button" className="text-button auth-back" disabled={busy} onClick={resendCode}>Resend verification code</button>
      <button type="button" className="text-button auth-back" disabled={busy} onClick={() => { setChallenge(null); setOtp(''); setError(''); setMode('login') }}>Back</button>
    </form>}
    {!challenge && mode === 'login' && <button type="button" className="text-button auth-back" disabled={busy} onClick={() => { setMode('request'); setError(''); setNotice('') }}>Request first-time access</button>}
    {(notice || (!challenge && sessionMessage)) && <div className="identity-notice" role="status">{notice || sessionMessage}</div>}
    {error && <p className="auth-error" role="alert">{error}</p>}
    <div className="auth-footnote"><span className="online-dot" /> MFA required <i /> Session protected</div>
  </section></div>
}

export function ChangePassword({ onDone }) {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event) {
    event.preventDefault(); setError('')
    if (newPassword !== confirmation) { setError('The new passwords do not match.'); return }
    setBusy(true)
    try { await api.post('/auth/change-password', { current_password: currentPassword, new_password: newPassword }); onDone() }
    catch (failure) { setError(getErrorMessage(failure)) }
    finally { setBusy(false) }
  }

  return <div className="auth-screen"><section className="auth-card">
    <div className="auth-brand"><span><Shield size={22} /><Fingerprint size={11} /></span><div><strong>SHIELD</strong><small>ACCOUNT SETUP</small></div></div>
    <p className="auth-kicker">FIRST SIGN-IN</p><h1>Choose a new password</h1>
    <p className="auth-intro">Your administrator issued a temporary password. Set a personal password to continue.</p>
    <form className="auth-form" onSubmit={submit}>
      <label>Temporary password<div className="auth-input"><KeyRound size={16} /><input required type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></div></label>
      <label>New password<div className="auth-input"><KeyRound size={16} /><input required type="password" minLength={12} autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /></div></label>
      <label>Confirm new password<div className="auth-input"><KeyRound size={16} /><input required type="password" minLength={12} autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></div></label>
      <span className="auth-hint">At least 12 characters, with uppercase, lowercase, and a number.</span>
      <button className="button button-primary auth-submit" disabled={busy}>{busy ? 'Saving…' : 'Save password'}</button>
    </form>
    {error && <p className="auth-error" role="alert">{error}</p>}
  </section></div>
}
