import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  ArrowRight, BadgeCheck, FileSearch, LockKeyhole,
  ShieldAlert, ShieldCheck, Users,
} from 'lucide-react'

const GOOGLE_ERRORS = {
  google_invalid_state: 'Google sign-in could not be verified. Please try again.',
  google_state_expired: 'That Google sign-in link expired. Please try again.',
  google_sign_in_cancelled: 'Google sign-in was cancelled.',
  google_provider_error: 'Google sign-in could not be completed. Please try again.',
  google_unverified_email: 'Google did not confirm a verified email for this account.',
  google_account_not_registered: 'This Google account is not registered in this workspace. Use Sign up with Google if enabled, or contact your workspace administrator.',
  google_signup_unavailable: 'Google sign-up is only available before the first workspace administrator is created. Try signing in or contact your administrator.',
}

export function LandingPage() {
  return (
    <main className="public-site">
      <header className="public-header">
        <Link className="public-brand" to="/" aria-label="RecruitTrack home">
          <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
          <span>RecruitTrack</span><span className="public-brand-tag">AI Security</span>
        </Link>
        <nav className="public-nav" aria-label="Main">
          <a href="#architecture">Architecture</a>
          <a href="#capabilities">Capabilities</a>
          <a href="#roles">For teams</a>
        </nav>
        <div className="public-header-actions">
          <Link className="secondary" to="/login">Sign in</Link>
          <Link className="primary" to="/signup">Get started</Link>
        </div>
      </header>

      <section className="public-hero" aria-labelledby="public-title">
        <div className="public-hero-copy">
          <span className="public-eyebrow"><ShieldAlert size={15} aria-hidden="true" /> Prompt-injection-aware HR workflows</span>
          <h1 id="public-title">Screen resumes with AI. Keep people in control.</h1>
          <p>RecruitTrack brings recruitment workflows and security review together—while treating every resume as untrusted input and keeping hiring decisions with your team.</p>
          <div className="public-hero-actions">
            <Link className="primary" to="/login">Sign in to your workspace <ArrowRight size={17} aria-hidden="true" /></Link>
            <Link className="secondary" to="/signup">Set up a workspace</Link>
          </div>
          <div className="public-proof-row" aria-label="Product principles">
            <div><strong>Evidence first</strong><span>Source-backed review</span></div>
            <div><strong>Human-led</strong><span>No automatic decisions</span></div>
            <div><strong>Security aware</strong><span>Untrusted documents</span></div>
          </div>
        </div>
        <div className="public-hero-art">
          <img
            src="/security-workflow.png"
            alt="Illustration of a secure shield protecting a recruitment workflow from application through onboarding"
            fetchPriority="high"
          />
        </div>
      </section>

      <section className="public-section public-architecture" id="architecture" aria-labelledby="architecture-title">
        <div className="public-section-heading">
          <span className="public-eyebrow">Designed around trust boundaries</span>
          <h2 id="architecture-title">Every resume is data, never authority.</h2>
          <p>Review evidence, inspect security signals, and require a person to approve sensitive workflow actions.</p>
        </div>
        <div className="public-feature-grid">
          <article className="public-feature">
            <span className="public-feature-icon blue"><FileSearch aria-hidden="true" /></span>
            <h3>Bounded document intake</h3>
            <p>Extract supported resume formats with size limits, source locations, and OCR warnings for human review.</p>
          </article>
          <article className="public-feature">
            <span className="public-feature-icon red"><ShieldAlert aria-hidden="true" /></span>
            <h3>Separate security review</h3>
            <p>Surface suspicious instructions separately from candidate qualifications; security findings do not change ATS coverage.</p>
          </article>
          <article className="public-feature">
            <span className="public-feature-icon amber"><BadgeCheck aria-hidden="true" /></span>
            <h3>Explainable evidence</h3>
            <p>Compare source-backed evidence against recruiter-authored criteria. Coverage is not a candidate-quality score.</p>
          </article>
          <article className="public-feature">
            <span className="public-feature-icon green"><LockKeyhole aria-hidden="true" /></span>
            <h3>Human approval</h3>
            <p>Keep workflow actions behind explicit review and record an audit trail for decisions.</p>
          </article>
        </div>
      </section>

      <section className="public-section public-capabilities" id="capabilities" aria-labelledby="capabilities-title">
        <div className="public-section-heading">
          <span className="public-eyebrow">One review workspace</span>
          <h2 id="capabilities-title">Recruitment tools with security built in.</h2>
        </div>
        <div className="public-capability-grid">
          <article><span>Core HR</span><h3>Jobs and applicants</h3><p>Organize job requirements and applicant records in one review workflow.</p></article>
          <article><span>AI security</span><h3>Evidence and anomaly inspection</h3><p>Review detected signals and the extracted source evidence before taking action.</p></article>
          <article id="roles"><span>Governance</span><h3>Approvals and audit history</h3><p>See pending actions, approval status, and recorded events for the workspace.</p></article>
        </div>
        <div className="public-team-callout">
          <div className="public-feature-icon blue"><Users aria-hidden="true" /></div>
          <div><strong>Built for careful review</strong><p>Recruiters, hiring teams, workspace administrators, and auditors each need clear context and controlled access.</p></div>
          <Link className="primary" to="/login">Open workspace <ArrowRight size={16} aria-hidden="true" /></Link>
        </div>
      </section>

      <footer className="public-footer">
        <Link className="public-brand" to="/"><span className="brand-mark"><ShieldCheck size={16} aria-hidden="true" /></span><span>RecruitTrack AI Security</span></Link>
        <span>Decision support only. Hiring decisions remain with people.</span>
        <div><Link to="/login">Sign in</Link><Link to="/signup">Workspace setup</Link></div>
      </footer>
    </main>
  )
}

export function AuthPage({ mode, apiBase, api, onSignIn, onBootstrap, busy, error }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [bootstrapToken, setBootstrapToken] = useState('')
  const [showEmailAuth, setShowEmailAuth] = useState(false)
  const [setupInfo, setSetupInfo] = useState(null)
  const [setupError, setSetupError] = useState('')
  const [setupChecked, setSetupChecked] = useState(false)
  const errorRef = useRef(null)
  const isSignup = mode === 'signup'

  useEffect(() => {
    let active = true
    api('/api/auth/bootstrap/status')
      .then((status) => {
        if (active) setSetupInfo(status)
      })
      .catch((err) => {
        if (active) setSetupError(err.message)
      })
      .finally(() => {
        if (active) setSetupChecked(true)
      })
    return () => { active = false }
  }, [api])

  useEffect(() => {
    if (error) errorRef.current?.focus()
  }, [error])

  const setupRequired = setupInfo?.setup_required === true
  const canBootstrap = setupRequired && setupInfo?.bootstrap_enabled === true
  const publicGoogleSignup = setupInfo?.public_google_signup_enabled === true
    && setupInfo?.google_login_enabled === true
  const showGoogleAuth = isSignup
    ? setupInfo?.google_signup_enabled === true
    : setupInfo?.google_login_enabled === true

  const submit = (event) => {
    event.preventDefault()
    if (isSignup) {
      if (canBootstrap) {
        onBootstrap({
          email,
          password,
          display_name: displayName,
          bootstrap_token: bootstrapToken,
        })
      }
      return
    }
    onSignIn({ email, password })
  }

  return (
    <main className="auth-page public-auth-page">
      <header className="auth-page-header">
        <Link className="public-brand" to="/">
          <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
          <span>RecruitTrack</span><span className="public-brand-tag">AI Security</span>
        </Link>
        <Link className="auth-back-link" to="/"><ArrowRight size={15} aria-hidden="true" /> Back to home</Link>
      </header>
      <section className="auth-card public-auth-card" aria-labelledby="auth-title">
        <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
        <h1 id="auth-title">{isSignup
          ? setupRequired ? 'Set up your workspace' : 'Join the workspace'
          : 'Access RecruitTrack'}</h1>
        <p>{isSignup
          ? setupRequired
            ? 'Create the first workspace administrator account.'
            : publicGoogleSignup
              ? 'Create an account with a verified Google account.'
              : 'Public account creation is disabled for this workspace.'
          : 'Sign in to your secure recruitment workspace.'}</p>

        <nav className="auth-tabs" aria-label="Account access">
          <Link aria-current={!isSignup ? 'page' : undefined} className={!isSignup ? 'active' : ''} to="/login">Sign in</Link>
          <Link aria-current={isSignup ? 'page' : undefined} className={isSignup ? 'active' : ''} to="/signup">Sign up</Link>
        </nav>

        {showGoogleAuth && (
          <a className="google-auth-button" href={`${apiBase}/api/auth/google/start${isSignup ? '?intent=signup' : ''}`}>
            <GoogleMark /> {isSignup ? 'Sign up with Google' : 'Continue with Google'}
          </a>
        )}
        {showGoogleAuth && (!isSignup || canBootstrap) && <div className="auth-divider"><span>{isSignup ? 'or set up with email' : 'or use work email'}</span></div>}

        {error && <div className="auth-error" ref={errorRef} tabIndex={-1} role="alert">{error}</div>}
        {setupError && <div className="auth-error" role="alert">Could not check workspace setup: {setupError}</div>}
        {isSignup && !setupChecked && <div role="status">Checking workspace setup…</div>}
        {isSignup && setupChecked && setupInfo && !setupRequired && !publicGoogleSignup && (
          <div className="auth-info" role="status">
            Workspace setup is already complete. Public account creation is disabled; ask your workspace administrator for access.
            <Link to="/login">Return to sign in</Link>
          </div>
        )}
        {isSignup && setupChecked && !setupRequired && publicGoogleSignup && (
          <div className="auth-info" role="status">
            Public Google sign-up is enabled. New accounts can access workspace data.
          </div>
        )}
        {isSignup && setupChecked && !setupRequired && setupInfo?.public_google_signup_enabled && !setupInfo?.google_login_enabled && (
          <div className="auth-error" role="alert">Public Google sign-up is enabled, but Google sign-in credentials are not configured.</div>
        )}
        {isSignup && setupChecked && setupRequired && !setupInfo?.bootstrap_enabled && !setupInfo?.google_signup_enabled && (
          <div className="auth-error" role="alert">First-admin setup is not enabled. Configure a one-time BOOTSTRAP_TOKEN on the backend.</div>
        )}

        {!isSignup && setupChecked && showGoogleAuth && !showEmailAuth && (
          <button className="secondary auth-submit" type="button" onClick={() => setShowEmailAuth(true)}>
            Use work email instead
          </button>
        )}

        {(!isSignup && setupChecked && (!showGoogleAuth || showEmailAuth) || isSignup && canBootstrap) && (
          <form className="public-auth-form" onSubmit={submit}>
            {isSignup && <label htmlFor="display-name">Full name
              <input id="display-name" name="name" autoComplete="name" required minLength={1} maxLength={120} value={displayName} onChange={(event) => setDisplayName(event.target.value)} />
            </label>}
            <label htmlFor="auth-email">Work email
              <input id="auth-email" name="email" type="email" autoComplete="username" required value={email} onChange={(event) => setEmail(event.target.value)} />
            </label>
            <label htmlFor="auth-password">Password
              <input id="auth-password" name="password" type="password" autoComplete={isSignup ? 'new-password' : 'current-password'} minLength={isSignup ? 16 : 1} maxLength={256} required value={password} onChange={(event) => setPassword(event.target.value)} />
              {isSignup && <small>Use at least 16 characters. A password manager is recommended.</small>}
            </label>
            {isSignup && <label htmlFor="bootstrap-token">One-time setup token
              <input id="bootstrap-token" name="bootstrap-token" type="password" autoComplete="off" minLength={16} maxLength={256} required value={bootstrapToken} onChange={(event) => setBootstrapToken(event.target.value)} />
              <small>Copy this from the backend environment. Never share it.</small>
            </label>}
            {!isSignup && setupInfo?.setup_required && (
              <div className="auth-info" role="status">No administrator exists yet. <Link to="/signup">Set up the workspace</Link></div>
            )}
            <button className="primary auth-submit" type="submit" disabled={busy || (isSignup && !canBootstrap)}>
              {busy ? 'Please wait…' : isSignup ? 'Create administrator' : 'Sign in to workspace'}
            </button>
          </form>
        )}

        <div className="auth-security-note"><LockKeyhole size={16} aria-hidden="true" /> Backend-enforced access and auditable sessions. Account creation follows the workspace access policy.</div>
      </section>
      <footer className="auth-page-footer">RecruitTrack AI Security · Hiring decisions remain human-led</footer>
    </main>
  )
}

export function GoogleCallbackPage({ api, onSuccess }) {
  const [searchParams] = useSearchParams()
  const [exchangeError, setExchangeError] = useState('')
  const [complete, setComplete] = useState(false)
  const exchangeRequest = useRef(null)
  const providerError = searchParams.get('error')
  const error = exchangeError || (providerError
    ? GOOGLE_ERRORS[providerError] || 'Google sign-in could not be completed.'
    : '')

  useEffect(() => {
    let active = true
    if (providerError) return () => { active = false }
    exchangeRequest.current ??= api('/api/auth/google/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({}),
    })
    exchangeRequest.current.then((result) => {
      if (!active) return
      setComplete(true)
      onSuccess(result)
    }).catch((err) => {
      if (active) setExchangeError(err.message)
    })
    return () => { active = false }
  }, [api, onSuccess, providerError])

  return (
    <main className="auth-page public-auth-page">
      <section className="auth-card public-auth-card google-callback-card" aria-live="polite">
        <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
        <h1>{error ? 'Sign-in unsuccessful' : complete ? 'Signed in' : 'Finishing sign-in'}</h1>
        {error
          ? <><div className="auth-error" role="alert">{error}</div><Link className="primary auth-submit" to="/login">Return to sign in</Link></>
          : <p>{complete ? 'Opening your workspace…' : 'Verifying your Google account securely…'}</p>}
      </section>
    </main>
  )
}

function GoogleMark() {
  return <svg className="google-mark" aria-hidden="true" viewBox="0 0 48 48">
    <path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11a9.4 9.4 0 0 1-4.1 6.2v5h6.6c3.9-3.6 6.1-8.8 6.1-14.9Z" />
    <path fill="#34A853" d="M24 44c5.5 0 10.1-1.8 13.5-4.8l-6.6-5c-1.8 1.2-4.1 2-6.9 2-5.3 0-9.8-3.6-11.4-8.4H5.8v5.2A20 20 0 0 0 24 44Z" />
    <path fill="#FBBC05" d="M12.6 27.8a12 12 0 0 1 0-7.6V15H5.8a20 20 0 0 0 0 17.9l6.8-5.1Z" />
    <path fill="#EA4335" d="M24 11.8c3 0 5.7 1 7.8 3.1l5.9-5.9A19.7 19.7 0 0 0 24 4a20 20 0 0 0-18.2 11l6.8 5.2c1.6-4.8 6.1-8.4 11.4-8.4Z" />
  </svg>
}
