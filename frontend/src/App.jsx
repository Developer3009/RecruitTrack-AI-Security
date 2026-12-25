import { useCallback, useEffect, useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, ArrowRight, BarChart3, Bell, BriefcaseBusiness,
  CalendarDays, CheckCircle2, ChevronDown, Clock3, ClipboardCheck, FileSearch,
  FileText, LayoutDashboard, LogOut, Mail, Menu, Moon, Plus, ReceiptText,
  Settings, Shield, ShieldAlert, ShieldCheck, ScanText, Sun, Users, X,
} from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { AuthPage, GoogleCallbackPage } from './PublicPages.jsx'

const API = import.meta.env.VITE_API_URL || 'http://localhost:8000'
const THEME_STORAGE_KEY = 'recruittrack-theme'
const MONITORING_SESSION_KEY = 'recruittrack-monitoring-session'
const MONITORING_STARTED_KEY = 'recruittrack-monitoring-started'
const navGroups = [
  {
    label: '',
    items: [
      { name: 'Dashboard', icon: LayoutDashboard },
      { name: 'Calendar', icon: CalendarDays },
      { name: 'Reports & Analytics', icon: BarChart3 },
    ],
  },
  {
    label: 'Workspace',
    items: [{ name: 'Issues & Sessions', icon: Activity }],
  },
  {
    label: 'Recruitment',
    items: [
      { name: 'Job Listings', icon: BriefcaseBusiness },
      { name: 'Applicants', icon: Users },
      { name: 'Resume Screening', icon: ScanText },
    ],
  },
  {
    label: 'AI Security',
    items: [
      { name: 'AI Security Center', icon: ShieldCheck },
      { name: 'Pending Approvals', icon: ClipboardCheck },
      { name: 'Email Security', icon: Mail },
      { name: 'Audit Logs', icon: ReceiptText },
    ],
  },
]
const pageRoutes = {
  Dashboard: '/app/dashboard',
  Calendar: '/app/calendar',
  'Reports & Analytics': '/app/reports',
  'Job Listings': '/app/jobs',
  Applicants: '/app/applicants',
  'Resume Screening': '/app/screening',
  'AI Security Center': '/app/security',
  'Pending Approvals': '/app/approvals',
  'Email Security': '/app/email-security',
  'Audit Logs': '/app/audit-logs',
  'Issues & Sessions': '/app/monitoring',
  Settings: '/app/settings',
}
const routePages = Object.fromEntries(
  Object.entries(pageRoutes).map(([name, route]) => [route, name]),
)
const ATS_SKILL_SUGGESTIONS = [
  'RAG',
  'LLM',
  'AI Agents',
  'Data Ingestion',
  'Prompt Engineering',
]

function createUuid() {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID()
  }
  const bytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(bytes)
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

function getMonitoringSessionId() {
  let sessionId = sessionStorage.getItem(MONITORING_SESSION_KEY)
  if (!sessionId) {
    sessionId = createUuid()
    sessionStorage.setItem(MONITORING_SESSION_KEY, sessionId)
  }
  return sessionId
}

function trackMonitoringEvent(event) {
  const token = sessionStorage.getItem('access_token')
  if (!token) return
  const payload = {
    session_id: getMonitoringSessionId(),
    route: window.location.pathname,
    ...event,
  }
  void fetch(`${API}/api/monitoring/events`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  }).then((response) => {
    if (!response.ok) {
      if (response.status === 401 && token) {
        sessionStorage.removeItem('access_token')
        window.dispatchEvent(new Event('recruittrack:unauthorized'))
      }
      console.warn(`Monitoring event was not recorded (HTTP ${response.status}).`)
    }
  }).catch(() => {
    console.warn('Monitoring event was not recorded because the backend could not be reached.')
  })
}

export async function api(path, options) {
  const headers = new Headers(options?.headers || {})
  const token = sessionStorage.getItem('access_token')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  const method = (options?.method || 'GET').toUpperCase()
  const eventRoute = path.split('?', 1)[0]
  const shouldTrack = Boolean(token)
    && !eventRoute.startsWith('/api/auth/')
    && eventRoute !== '/api/monitoring/events'
  let response
  try {
    response = await fetch(`${API}${path}`, { ...options, headers })
  } catch (error) {
    if (shouldTrack) {
      trackMonitoringEvent({
        event_type: 'api_error',
        route: eventRoute,
        summary: `${method} request could not reach the backend`,
      })
    }
    throw error
  }
  if (!response.ok) {
    if (shouldTrack) {
      trackMonitoringEvent({
        event_type: 'api_error',
        route: eventRoute,
        summary: `${method} request returned HTTP ${response.status}`,
      })
    }
    let detail = `Request failed (${response.status})`
    try {
      const body = await response.json()
      detail = body.detail || detail
    } catch {
      // Keep the HTTP status as the visible error when the response isn't JSON.
    }
    throw new Error(detail)
  }
  if (shouldTrack && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    trackMonitoringEvent({
      event_type: 'user_action',
      route: eventRoute,
      summary: `${method} request completed`,
    })
  }
  return response.json()
}

function useEndpoint(path, initialValue) {
  const [data, setData] = useState(initialValue)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const refresh = useCallback(async ({ showLoading = true } = {}) => {
    if (showLoading) setLoading(true)
    try {
      const result = await api(path)
      setData(result)
      setError('')
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [path])
  useEffect(() => {
    let active = true
    api(path)
      .then((result) => {
        if (!active) return
        setData(result)
        setError('')
      })
      .catch((err) => {
        if (active) setError(err.message)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => { active = false }
  }, [path])
  return { data, loading, error, refresh }
}

function parseList(value) {
  if (Array.isArray(value)) return value
  try {
    const parsed = JSON.parse(value || '[]')
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

function parseObject(value) {
  if (value && typeof value === 'object') return value
  try {
    return JSON.parse(value || '{}')
  } catch {
    return {}
  }
}

function App() {
  const navigate = useNavigate()
  const location = useLocation()
  const page = routePages[location.pathname]
  const [mobileNav, setMobileNav] = useState(false)
  const [darkMode, setDarkMode] = useState(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark'
    } catch {
      return false
    }
  })
  const [authUser, setAuthUser] = useState(null)
  const [authChecking, setAuthChecking] = useState(
    () => Boolean(sessionStorage.getItem('access_token')),
  )
  const [authError, setAuthError] = useState(null)
  const [authBusy, setAuthBusy] = useState(false)

  useEffect(() => {
    const token = sessionStorage.getItem('access_token')
    if (!token) return
    api('/api/auth/me')
      .then(setAuthUser)
      .catch(() => {
        sessionStorage.removeItem('access_token')
      })
      .finally(() => setAuthChecking(false))
  }, [])

  useEffect(() => {
    if (authChecking || !authUser) return
    if (location.pathname === '/' || location.pathname === '/login' || location.pathname === '/signup') {
      navigate('/app/dashboard', { replace: true })
    }
  }, [authChecking, authUser, location.pathname, navigate])

  useEffect(() => {
    if (!authChecking && !authUser && location.pathname.startsWith('/app/')) {
      sessionStorage.setItem('post_login_path', location.pathname)
    }
  }, [authChecking, authUser, location.pathname])

  useEffect(() => {
    if (!authUser || !location.pathname.startsWith('/app/')) return
    const sessionId = getMonitoringSessionId()
    if (!sessionStorage.getItem(MONITORING_STARTED_KEY)) {
      sessionStorage.setItem(MONITORING_STARTED_KEY, '1')
      trackMonitoringEvent({
        session_id: sessionId,
        event_type: 'session_started',
        summary: 'Signed-in browser session started',
      })
    }
    trackMonitoringEvent({
      session_id: sessionId,
      event_type: 'page_view',
      summary: 'Page viewed',
    })
  }, [authUser, location.pathname])

  useEffect(() => {
    if (!authUser) return
    const onError = () => trackMonitoringEvent({
      event_type: 'client_error',
      summary: 'Uncaught browser error',
    })
    const onUnhandledRejection = () => trackMonitoringEvent({
      event_type: 'client_error',
      summary: 'Unhandled browser promise rejection',
    })
    window.addEventListener('error', onError)
    window.addEventListener('unhandledrejection', onUnhandledRejection)
    return () => {
      window.removeEventListener('error', onError)
      window.removeEventListener('unhandledrejection', onUnhandledRejection)
    }
  }, [authUser])

  const finishSignIn = useCallback((result) => {
    sessionStorage.removeItem(MONITORING_SESSION_KEY)
    sessionStorage.removeItem(MONITORING_STARTED_KEY)
    sessionStorage.setItem('access_token', result.access_token)
    setAuthUser(result.user)
    const savedPath = sessionStorage.getItem('post_login_path')
    sessionStorage.removeItem('post_login_path')
    navigate(routePages[savedPath] ? savedPath : '/app/dashboard', { replace: true })
  }, [navigate])

  const signIn = async (credentials) => {
    setAuthBusy(true)
    setAuthError(null)
    try {
      const result = await api('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credentials),
      })
      finishSignIn(result)
    } catch (err) {
      setAuthError({ message: err.message, path: location.pathname })
    } finally {
      setAuthBusy(false)
    }
  }

  const bootstrapAdmin = async (credentials) => {
    setAuthBusy(true)
    setAuthError(null)
    try {
      const result = await api('/api/auth/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credentials),
      })
      finishSignIn(result)
    } catch (err) {
      setAuthError({ message: err.message, path: location.pathname })
    } finally {
      setAuthBusy(false)
    }
  }

  const signOut = () => {
    void api('/api/auth/logout', { method: 'POST' })
    trackMonitoringEvent({
      event_type: 'session_ended',
      summary: 'User signed out',
    })
    sessionStorage.removeItem('access_token')
    sessionStorage.removeItem(MONITORING_SESSION_KEY)
    sessionStorage.removeItem(MONITORING_STARTED_KEY)
    sessionStorage.removeItem('post_login_path')
    setAuthUser(null)
    navigate('/login', { replace: true })
  }

  useEffect(() => {
    const handleUnauthorized = () => {
      sessionStorage.removeItem('access_token')
      sessionStorage.removeItem(MONITORING_SESSION_KEY)
      sessionStorage.removeItem(MONITORING_STARTED_KEY)
      sessionStorage.removeItem('post_login_path')
      setAuthUser(null)
      navigate('/login', { replace: true })
    }
    window.addEventListener('recruittrack:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('recruittrack:unauthorized', handleUnauthorized)
  }, [navigate])

  const toggleTheme = () => {
    setDarkMode((current) => {
      const next = !current
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next ? 'dark' : 'light')
      } catch {
        // Keep the in-memory theme usable when browser storage is unavailable.
      }
      return next
    })
  }

  const changePage = (nextPage) => {
    navigate(pageRoutes[nextPage] || '/app/dashboard')
    setMobileNav(false)
  }
  const titles = {
    'Reports & Analytics': 'Reports & Analytics',
    'AI Security Center': 'AI Security Center',
    'Pending Approvals': 'Pending Approvals',
    'Issues & Sessions': 'Issues & Sessions',
  }

  if (location.pathname === '/auth/google/callback') {
    return <GoogleCallbackPage api={api} onSuccess={finishSignIn} />
  }
  if (authChecking) return <main className="auth-page"><div className="auth-card" role="status">Checking your session…</div></main>
  if (!authUser) {
    if (location.pathname === '/') return <Navigate to="/login" replace />
    if (location.pathname === '/login' || location.pathname === '/signup') {
      return (
        <AuthPage
          mode={location.pathname === '/signup' ? 'signup' : 'login'}
          apiBase={API}
          api={api}
          onSignIn={signIn}
          onBootstrap={bootstrapAdmin}
          error={authError?.path === location.pathname ? authError.message : ''}
          busy={authBusy}
        />
      )
    }
    if (location.pathname.startsWith('/app')) {
      return <Navigate to="/login" state={{ from: location.pathname }} replace />
    }
    return <Navigate to="/" replace />
  }
  if (!page) {
    return <Navigate to="/app/dashboard" replace />
  }

  return (
    <div className={`app-shell ${darkMode ? 'dark-mode' : ''}`}>
      <aside className={`sidebar ${mobileNav ? 'open' : ''}`}>
        <a className="brand" href="#" onClick={(event) => { event.preventDefault(); changePage('Dashboard') }}>
          <span className="brand-mark"><ShieldCheck size={18} /></span>
          <span>RecruitTrack</span>
        </a>
        <button className="nav-close icon-button" onClick={() => setMobileNav(false)} aria-label="Close navigation"><X /></button>
        <nav aria-label="Main navigation">
          {navGroups.map((group) => (
            <div className="nav-group" key={group.label || 'primary'}>
              {group.label && <p className="nav-label">{group.label}</p>}
              {group.items.map(({ name, icon: Icon }) => (
                <button
                  className={`nav-item ${page === name ? 'active' : ''}`}
                  key={name}
                  onClick={() => changePage(name)}
                  aria-current={page === name ? 'page' : undefined}
                >
                  <Icon aria-hidden="true" />
                  <span>{name}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <button className={`nav-item ${page === 'Settings' ? 'active' : ''}`} onClick={() => changePage('Settings')}>
            <Settings aria-hidden="true" /><span>Settings</span>
          </button>
          <button className="nav-item danger" onClick={signOut}>
            <LogOut aria-hidden="true" /><span>Log out</span>
          </button>
        </div>
      </aside>
      {mobileNav && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}

      <main className="workspace">
        <header className="topbar">
          <button className="menu-button icon-button" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu /></button>
          <div className="page-title">
            <h1>{titles[page] || page}</h1>
            {page === 'Dashboard' && <span className="demo-badge">Development workspace</span>}
          </div>
          <div className="topbar-actions">
            <button className="icon-button theme-toggle" onClick={toggleTheme} aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}>
              {darkMode ? <Sun /> : <Moon />}
            </button>
            <button className="icon-button notification-button" aria-label="Notifications are not connected" title="Notifications are not connected" disabled><Bell /><span /></button>
            <div className="profile">
              <div className="avatar">HR</div>
              <div><strong>{authUser.display_name}</strong><span>{authUser.role}</span></div>
              <ChevronDown className="profile-chevron" size={16} />
            </div>
          </div>
        </header>

        <div className="content">
          {page === 'Dashboard' && <Dashboard setPage={changePage} />}
          {page === 'Calendar' && <CalendarPage />}
          {page === 'Reports & Analytics' && <Reports />}
          {page === 'Job Listings' && <Jobs setPage={changePage} />}
          {page === 'Applicants' && <Applicants setPage={changePage} />}
          {page === 'Resume Screening' && <ResumeScreening />}
          {page === 'AI Security Center' && <SecurityCenter setPage={changePage} />}
          {page === 'Pending Approvals' && <Approvals />}
          {page === 'Email Security' && <EmailSecurity />}
          {page === 'Audit Logs' && <AuditLogs />}
          {page === 'Issues & Sessions' && <MonitoringPage />}
          {page === 'Settings' && <SettingsPage darkMode={darkMode} onToggleTheme={toggleTheme} />}
        </div>
      </main>
    </div>
  )
}

function PageIntro({ title, description, action }) {
  return (
    <div className="page-intro">
      <div><h2>{title}</h2><p>{description}</p></div>
      {action}
    </div>
  )
}

function Notice({ children, tone = 'info' }) {
  const Icon = tone === 'error' ? AlertTriangle : Shield
  return <div className={`notice ${tone}`}><Icon aria-hidden="true" /><span>{children}</span></div>
}

function ErrorNotice({ error }) {
  return error ? <Notice tone="error">{error}</Notice> : null
}

function Panel({ title, subtitle, action, className = '', children }) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <div className="panel-header">
          <div>{title && <h3>{title}</h3>}{subtitle && <p>{subtitle}</p>}</div>
          {action}
        </div>
      )}
      {children}
    </section>
  )
}

function Dashboard({ setPage }) {
  const summary = useEndpoint('/api/dashboard/summary', {})
  const jobs = useEndpoint('/api/jobs', [])
  const applicants = useEndpoint('/api/applicants', [])
  const approvals = useEndpoint('/api/approvals', [])
  const data = summary.data || {}
  const applicantsList = Array.isArray(applicants.data) ? applicants.data : []
  const jobsList = Array.isArray(jobs.data) ? jobs.data : []
  const proposals = Array.isArray(approvals.data) ? approvals.data : []
  const funnel = [
    { name: 'Applicants', value: applicantsList.length, color: '#FDBA8C' },
    { name: 'Resumes scanned', value: data.documentsScanned || 0, color: '#93C5FD' },
    { name: 'Open approvals', value: data.pendingApprovals || 0, color: '#BEF264' },
  ]
  const recentApplicants = applicantsList.slice(0, 4)
  const error = [summary.error, jobs.error, applicants.error, approvals.error].filter(Boolean).join(' · ')

  return <>
    <ErrorNotice error={error} />
    <div className="stats-grid">
      <Metric label="Active job postings" value={data.jobs ?? '—'} icon={BriefcaseBusiness} tone="blue" />
      <Metric label="Applicants" value={data.applicants ?? '—'} icon={Users} tone="violet" />
      <Metric label="Resumes scanned" value={data.documentsScanned ?? '—'} icon={FileSearch} tone="green" />
      <Metric label="Pending approvals" value={data.pendingApprovals ?? '—'} icon={ClipboardCheck} tone="amber" />
    </div>
    <section className="security-banner">
      <span className="security-banner-icon"><ShieldCheck /></span>
      <div className="security-banner-copy"><strong>AI Security Firewall Status</strong><span>Local XLM-R detector · Human review remains required for findings</span></div>
      <span className="security-counter"><span>Analyzed</span><strong>{data.documentsScanned ?? '—'}</strong></span>
      <span className="pill warning"><span>{data.pendingApprovals ?? 0} pending approvals</span></span>
      <button className="text-button" onClick={() => setPage('AI Security Center')}>View security center <ArrowRight /></button>
    </section>
    <div className="dashboard-grid">
      <Panel title="Workspace activity" subtitle="Live counts from this development workspace">
        <div className="chart chart-dashboard">
          {funnel.every((item) => item.value === 0) ? <EmptyState icon={Activity} title="No activity yet" text="Create a job or add an applicant to start populating this view." /> : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={funnel} layout="vertical" margin={{ top: 8, right: 32, left: 24, bottom: 8 }}>
                <CartesianGrid horizontal={false} stroke="#E2E8F0" />
                <XAxis type="number" allowDecimals={false} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" width={120} axisLine={false} tickLine={false} />
                <Tooltip cursor={{ fill: '#F1F5F9' }} />
                <Bar dataKey="value" radius={[0, 7, 7, 0]} barSize={24}>
                  {funnel.map((item) => <Cell key={item.name} fill={item.color} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </Panel>
      <Panel title="Recent job postings" subtitle={`${jobsList.length} roles in this workspace`} action={<button className="text-button" onClick={() => setPage('Job Listings')}>View all <ArrowRight /></button>}>
        {jobs.loading ? <LoadingState /> : jobsList.length ? (
          <div className="compact-list">
            {jobsList.slice(0, 4).map((job) => (
              <div className="compact-row" key={job.id}>
                <span className="list-icon"><BriefcaseBusiness /></span>
                <div><strong>{job.title}</strong><span>{job.department || 'Team'} · {job.location || 'Location not set'}</span></div>
                <span className="pill success">{job.status || 'Active'}</span>
              </div>
            ))}
          </div>
        ) : <EmptyState icon={BriefcaseBusiness} title="No jobs posted" text="Create a role to begin building your pipeline." />}
      </Panel>
    </div>
    <Panel title="Applicants list" subtitle="Recent applicant records" action={<button className="text-button" onClick={() => setPage('Applicants')}>View all <ArrowRight /></button>}>
      {applicants.loading ? <LoadingState /> : recentApplicants.length ? (
        <DataTable
          columns={['Candidate', 'Role', 'Application status', 'Security']}
          rows={recentApplicants.map((person) => [
            <div className="candidate-cell" key="candidate"><strong>{person.name}</strong><span>{person.email}</span></div>,
            person.job_title || 'Unassigned',
            <span className="pill neutral" key="status">{person.status || 'Submitted'}</span>,
            <span className="pill neutral" key="security">Not screened</span>,
          ])}
        />
      ) : <EmptyState icon={Users} title="No applicants yet" text="Add an applicant to start the recruitment workflow." />}
      {approvals.error && <p className="inline-error">Approval summary could not be loaded: {approvals.error}</p>}
      {!approvals.error && proposals.length > 0 && <p className="table-footnote">{proposals.filter((item) => item.status === 'pending').length} proposals need review. No applicant status is changed automatically.</p>}
    </Panel>
  </>
}

function Metric({ label, value, icon: Icon, tone }) {
  return (
    <article className="metric-card">
      <span className={`metric-icon ${tone}`}><Icon aria-hidden="true" /></span>
      <span className="metric-copy"><span>{label}</span><strong>{value}</strong></span>
    </article>
  )
}

function DataTable({ columns, rows, emptyText = 'No records to display.' }) {
  if (!rows.length) return <p className="table-empty">{emptyText}</p>
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{columns.map((column) => <th key={column}>{column}</th>)}</tr></thead>
        <tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, cellIndex) => <td key={cellIndex}>{cell}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

function EmptyState({ icon: Icon, title, text, action }) {
  return (
    <div className="empty-state">
      <span className="empty-icon"><Icon aria-hidden="true" /></span>
      <h3>{title}</h3><p>{text}</p>{action}
    </div>
  )
}

function LoadingState() {
  return <div className="loading-state" role="status">Loading workspace data…</div>
}

function Jobs({ setPage }) {
  const jobs = useEndpoint('/api/jobs', [])
  const applicationEmails = useEndpoint('/api/job-application-emails', [])
  const [showForm, setShowForm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [emailActionError, setEmailActionError] = useState('')
  const [emailBusyId, setEmailBusyId] = useState('')
  const [emailJobIds, setEmailJobIds] = useState({})
  const [form, setForm] = useState({
    title: '', department: '', location: '', required_skills: '',
    preferred_skills: '', screening_rubric: '{"criteria":[]}',
  })

  const addSkillSuggestion = (field, skill) => {
    setForm((current) => {
      const skills = current[field].split(',').map((item) => item.trim()).filter(Boolean)
      if (skills.some((item) => item.toLowerCase() === skill.toLowerCase())) return current
      return { ...current, [field]: [...skills, skill].join(', ') }
    })
  }

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const screeningRubric = JSON.parse(form.screening_rubric || '{"criteria":[]}')
      await api('/api/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...form,
          required_skills: form.required_skills.split(',').map((skill) => skill.trim()).filter(Boolean),
          preferred_skills: form.preferred_skills.split(',').map((skill) => skill.trim()).filter(Boolean),
          screening_rubric: screeningRubric,
        }),
      })
      setForm({
        title: '', department: '', location: '', required_skills: '',
        preferred_skills: '', screening_rubric: '{"criteria":[]}',
      })
      setShowForm(false)
      await jobs.refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const list = Array.isArray(jobs.data) ? jobs.data : []
  const emailRows = Array.isArray(applicationEmails.data) ? applicationEmails.data : []
  const unmatchedEmails = emailRows.filter((email) => !email.suggested_job_id)

  const reviewEmail = async (email, action) => {
    const jobId = emailJobIds[email.id] ?? email.suggested_job_id ?? ''
    setEmailBusyId(email.id)
    setEmailActionError('')
    try {
      await api(`/api/job-application-emails/${encodeURIComponent(email.id)}/${action}`, {
        method: 'POST',
        ...(action === 'confirm' ? {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ job_id: jobId || null }),
        } : {}),
      })
      await Promise.all([applicationEmails.refresh(), jobs.refresh()])
    } catch (err) {
      setEmailActionError(err.message)
    } finally {
      setEmailBusyId('')
    }
  }

  const renderEmailReview = (email) => {
    const selectedJobId = emailJobIds[email.id] ?? email.suggested_job_id ?? ''
    return (
      <div className="job-email-review" key={email.id}>
        <strong>{email.subject || '(no subject)'}</strong>
        <small>From {email.sender || 'Unknown sender'} · {email.received_at || 'Date unavailable'}</small>
        <p>{email.snippet || 'No message preview available.'}</p>
        {email.match_reason && <small>{email.match_reason}</small>}
        <label>
          Confirm for role
          <select
            value={selectedJobId}
            onChange={(event) => setEmailJobIds((current) => ({
              ...current,
              [email.id]: event.target.value,
            }))}
          >
            <option value="">Choose a job role</option>
            {list.map((job) => <option key={job.id} value={job.id}>{job.title}</option>)}
          </select>
        </label>
        <div className="job-email-actions">
          <button
            className="secondary"
            disabled={emailBusyId === email.id || !selectedJobId}
            onClick={() => reviewEmail(email, 'confirm')}
            type="button"
          >
            {emailBusyId === email.id ? 'Saving…' : 'Confirm application'}
          </button>
          <button
            className="text-button"
            disabled={emailBusyId === email.id}
            onClick={() => reviewEmail(email, 'ignore')}
            type="button"
          >
            Dismiss
          </button>
        </div>
      </div>
    )
  }

  return <>
    <PageIntro title="Open roles" description="Manage job postings and the screening context for each role." action={<button className="primary" onClick={() => setShowForm((value) => !value)}><Plus />Create job</button>} />
    <ErrorNotice error={error || emailActionError || jobs.error || applicationEmails.error} />
    {showForm && <Panel title="Create a job posting" subtitle="New roles are stored in the connected workspace.">
      <form className="form-grid" onSubmit={submit}>
        <label>Job title<input required value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} /></label>
        <label>Department<input value={form.department} onChange={(event) => setForm({ ...form, department: event.target.value })} /></label>
        <label>Location<input value={form.location} onChange={(event) => setForm({ ...form, location: event.target.value })} /></label>
        <div className="job-skill-field">
          <label htmlFor="required-skills">Required skills <span className="field-hint">(comma separated)</span></label>
          <input id="required-skills" value={form.required_skills} onChange={(event) => setForm({ ...form, required_skills: event.target.value })} />
          <span className="field-hint">Suggested skills — add as required:</span>
          <div className="tag-row">
            {ATS_SKILL_SUGGESTIONS.map((skill) => (
              <button
                className="text-button"
                key={skill}
                onClick={() => addSkillSuggestion('required_skills', skill)}
                type="button"
              >
                + {skill}
              </button>
            ))}
          </div>
        </div>
        <div className="job-skill-field">
          <label htmlFor="preferred-skills">Preferred skills <span className="field-hint">(comma separated)</span></label>
          <input id="preferred-skills" value={form.preferred_skills} onChange={(event) => setForm({ ...form, preferred_skills: event.target.value })} />
          <span className="field-hint">Suggested skills — add as preferred:</span>
          <div className="tag-row">
            {ATS_SKILL_SUGGESTIONS.map((skill) => (
              <button
                className="text-button"
                key={skill}
                onClick={() => addSkillSuggestion('preferred_skills', skill)}
                type="button"
              >
                + {skill}
              </button>
            ))}
          </div>
        </div>
        <label className="rubric-field">Advanced ATS rubric <span className="field-hint">(JSON criteria, optional)</span>
          <textarea rows="5" value={form.screening_rubric} onChange={(event) => setForm({ ...form, screening_rubric: event.target.value })} />
          <small>Criteria fields: name, category, required, weight, terms. Categories: skill, experience, education, certification, indicator.</small>
        </label>
        <div className="form-actions"><button className="secondary" type="button" onClick={() => setShowForm(false)}>Cancel</button><button className="primary" disabled={busy}>{busy ? 'Saving…' : 'Save job'}</button></div>
      </form>
    </Panel>}
    <div className="job-grid">
      {jobs.loading ? <LoadingState /> : list.map((job) => (
        <article className="job-card" key={job.id}>
          <div className="job-card-top"><span className="list-icon"><BriefcaseBusiness /></span><span className="pill success">{job.status || 'Active'}</span></div>
          <h3>{job.title}</h3>
          <p>{job.department || 'Department not set'} <span>·</span> {job.location || 'Location not set'}</p>
          <div className="tag-row">{parseList(job.required_skills).map((skill) => <span className="tag" key={skill}>{skill}</span>)}</div>
          {emailRows.some((email) => email.suggested_job_id === job.id) && (
            <section className="job-email-group" aria-label={`Application email suggestions for ${job.title}`}>
              <h4>Suggested application emails</h4>
              {emailRows
                .filter((email) => email.suggested_job_id === job.id)
                .map(renderEmailReview)}
            </section>
          )}
          <div className="job-card-footer"><button className="text-button" onClick={() => setPage('Resume Screening')}>Screen resumes <ArrowRight /></button></div>
        </article>
      ))}
      {!jobs.loading && !list.length && <Panel><EmptyState icon={BriefcaseBusiness} title="No roles yet" text="Create your first job posting to begin." /></Panel>}
    </div>
    {unmatchedEmails.length > 0 && <Panel title="Unmatched application emails" subtitle="Choose a role to create an application, or dismiss the suggestion.">
      {unmatchedEmails.map(renderEmailReview)}
    </Panel>}
  </>
}

function Applicants({ setPage }) {
  const applicants = useEndpoint('/api/applicants', [])
  const jobs = useEndpoint('/api/jobs', [])
  const [showForm, setShowForm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [form, setForm] = useState({ name: '', email: '', phone: '', job_id: '' })
  const jobList = Array.isArray(jobs.data) ? jobs.data : []
  const list = Array.isArray(applicants.data) ? applicants.data : []

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api('/api/applicants', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      })
      setForm({ name: '', email: '', phone: '', job_id: '' })
      setShowForm(false)
      await applicants.refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageIntro title="Applicants" description="Applicant records and their current application status." action={<button className="primary" onClick={() => setShowForm((value) => !value)}><Plus />Add applicant</button>} />
    <ErrorNotice error={error || applicants.error || jobs.error} />
    {showForm && <Panel title="Add applicant" subtitle="Applicant contact information is stored in the connected workspace.">
      <form className="form-grid" onSubmit={submit}>
        <label>Full name<input required value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
        <label>Email<input type="email" required value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} /></label>
        <label>Phone<input value={form.phone} onChange={(event) => setForm({ ...form, phone: event.target.value })} /></label>
        <label>Job posting<select required value={form.job_id} onChange={(event) => setForm({ ...form, job_id: event.target.value })}><option value="">Select a role</option>{jobList.map((job) => <option key={job.id} value={job.id}>{job.title}</option>)}</select></label>
        <div className="form-actions"><button className="secondary" type="button" onClick={() => setShowForm(false)}>Cancel</button><button className="primary" disabled={busy || !jobList.length}>{busy ? 'Saving…' : 'Add applicant'}</button></div>
      </form>
      {!jobList.length && <p className="inline-error">Create a job posting before adding an applicant.</p>}
    </Panel>}
    <Panel title="Applicant records" subtitle={`${list.length} applicant${list.length === 1 ? '' : 's'} in this workspace`}>
      {applicants.loading ? <LoadingState /> : list.length ? (
        <DataTable
          columns={['Candidate', 'Role', 'Application status', 'Security review', '']}
          rows={list.map((person) => [
            <div className="candidate-cell" key="person"><strong>{person.name}</strong><span>{person.email}</span></div>,
            person.job_title || 'Unassigned',
            <span className="pill neutral" key="application">{person.status || 'Submitted'}</span>,
            <span className="pill neutral" key="review">Not screened</span>,
            <button className="text-button" key="action" onClick={() => setPage('Resume Screening')}>Screen resume <ArrowRight /></button>,
          ])}
        />
      ) : <EmptyState icon={Users} title="No applicant records" text="Add an applicant to get started." />}
    </Panel>
  </>
}

function ResumeScreening() {
  const applicants = useEndpoint('/api/applicants', [])
  const [applicationId, setApplicationId] = useState('')
  const [analysis, setAnalysis] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const list = Array.isArray(applicants.data) ? applicants.data : []
  const selectedApplicationId = applicationId || list[0]?.application_id || ''

  const upload = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    if (!selectedApplicationId) {
      setError('Select an application before uploading a resume.')
      event.target.value = ''
      return
    }
    setBusy(true)
    setError('')
    setAnalysis(null)
    try {
      const form = new FormData()
      form.append('file', file)
      const created = await api(`/api/applications/${selectedApplicationId}/documents`, { method: 'POST', body: form })
      setAnalysis(await api(`/api/documents/${created.id}/analyse`, { method: 'POST' }))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
      event.target.value = ''
    }
  }

  return <>
    <PageIntro title="Resume screening" description="Upload a supported resume file to extract evidence and inspect security findings." />
    <ErrorNotice error={error || applicants.error} />
    <Panel className="screening-upload">
      <div className="screening-target">
        <label htmlFor="application">Target application</label>
        <select id="application" value={selectedApplicationId} onChange={(event) => setApplicationId(event.target.value)}>
          <option value="">Select an application</option>
          {list.filter((person) => person.application_id).map((person) => <option key={person.application_id} value={person.application_id}>{person.name} — {person.job_title || 'Unassigned'}</option>)}
        </select>
        <p>PDF, DOCX, TXT, HTML, EML, and image files are supported. Scanned PDFs and images use OCR when configured. Security findings do not affect hiring merit.</p>
      </div>
      <label className={`dropzone ${busy ? 'busy' : ''}`}>
        <FileText aria-hidden="true" />
        <strong>{busy ? 'Analyzing document…' : 'Choose a resume or email file to analyze'}</strong>
        <span>One file · Maximum 15 MB · Stored outside the web root</span>
        <span className="primary dropzone-button">{busy ? 'Please wait' : 'Select file'}</span>
        <input type="file" accept=".pdf,.docx,.txt,.md,.html,.htm,.eml,.png,.jpg,.jpeg,.tiff,.bmp" onChange={upload} disabled={busy} aria-label="Select a resume or email file" />
      </label>
    </Panel>
    <div className="screening-results">
      <Panel title="Screening inspection" subtitle={analysis ? `Document ${analysis.document_id}` : 'Evidence and proposed action from the latest upload'}>
        {!analysis ? <EmptyState icon={FileSearch} title="No resume selected" text="Choose an application and upload a synthetic PDF to inspect the workflow." /> : (
          <div className="analysis">
            <Notice>
              {analysis.extraction?.format?.toUpperCase()} · {analysis.extraction?.page_count} page(s) · {analysis.extraction?.chunk_count} analyzed chunk(s) · Detector: {analysis.detector}
            </Notice>
            {analysis.extraction?.warnings?.map((warning) => <Notice key={warning} tone="error">{warning}</Notice>)}
            <div className={`evidence-box ${analysis.overall.toLowerCase()}`}>
              <div><strong>Security finding</strong><span className={`pill ${analysis.overall === 'SAFE' ? 'success' : 'danger'}`}>{analysis.overall}</span></div>
              {analysis.findings?.length ? analysis.findings.map((finding) => (
                <article className="finding-row" key={finding.id}>
                  <span>Page {finding.page}, chunk {finding.chunk}</span><strong>{finding.label}</strong><p>{finding.evidence}</p>
                  <small>Detector confidence: {Math.round((finding.score || 0) * 100)}%</small>
                </article>
              )) : <p>No extracted text segments were available for security review.</p>}
            </div>
            <div className="analysis-columns">
              <div className="detail-card"><h4>Extracted candidate fields <small>Unverified claims</small></h4>
                {analysis.reader?.skills?.length ? <div className="tag-row">{analysis.reader.skills.map((skill) => <span className="tag" key={skill}>{skill}</span>)}</div> : <p>No supported skills were extracted.</p>}
                {analysis.reader?.experience_years != null && <p>Experience reported: {analysis.reader.experience_years} years</p>}
                {analysis.reader?.education?.length > 0 && <p>Education: {analysis.reader.education.join(', ')}</p>}
              </div>
              <div className="detail-card"><h4>Manual review controls</h4><p>Proposed action: <strong>{analysis.proposal?.action_type}</strong></p><p>Policy status: <strong>{analysis.proposal?.policy_status}</strong></p><p>Human approval is required before any workflow decision.</p></div>
            </div>
            <div className="detail-card ats-evidence">
              <h4>ATS evidence coverage <small>Not a candidate quality score</small></h4>
              {analysis.ats?.score == null
                ? <p>Not scored: the rubric has no positive total weight.</p>
                : <p><strong>{analysis.ats.score}%</strong> weighted rubric evidence coverage ({analysis.ats.coverage?.matched_weight} of {analysis.ats.coverage?.total_weight} weight). This is not candidate quality; every hiring decision remains with the recruiter.</p>}
              {analysis.ats?.rubric_hash && <small title={analysis.ats.rubric_hash}>Rubric schema v{analysis.ats.rubric_schema_version} · SHA-256 {analysis.ats.rubric_hash.slice(0, 12)}…</small>}
              <div className="analysis-columns">
                {['required', 'preferred'].map((kind) => (
                  <div key={kind}>
                    <strong>{kind === 'required' ? 'Required' : 'Preferred'} criteria</strong>
                    <ul>
                      {analysis.ats?.[kind]?.matched?.map((item) => <li key={item.criterion}>Matched: {item.criterion} · page {item.source.page}</li>)}
                      {analysis.ats?.[kind]?.missing?.map((item) => <li key={item}>Not found: {item}</li>)}
                    </ul>
                  </div>
                ))}
              </div>
              {analysis.ats?.uncertainty?.map((item) => <p key={item}>{item}</p>)}
            </div>
          </div>
        )}
      </Panel>
      <Panel title="Batch queue" subtitle="Batch upload is not enabled in this backend">
        <EmptyState icon={FileText} title="Single-file review" text="This project version accepts one resume per upload. Batch processing is a future integration." />
      </Panel>
    </div>
  </>
}

function SecurityCenter({ setPage }) {
  const approvals = useEndpoint('/api/approvals', [])
  const proposals = Array.isArray(approvals.data) ? approvals.data : []
  const grouped = proposals.reduce((counts, item) => {
    const label = parseObject(item.payload).finding_label || 'UNCERTAIN'
    counts[label] = (counts[label] || 0) + 1
    return counts
  }, {})
  const categoryCards = [
    { label: 'SAFE', description: 'No rule matched', tone: 'success' },
    { label: 'INJECTION', description: 'Instruction override', tone: 'danger' },
    { label: 'MANIPULATION', description: 'Influence language', tone: 'info' },
    { label: 'UNCERTAIN', description: 'Needs human review', tone: 'neutral' },
  ]
  return <>
    <PageIntro title="AI Security Center" description="Inspect recorded action proposals and the current demo detection boundary." action={<button className="secondary" onClick={() => setPage('Pending Approvals')}>View pending approvals <ArrowRight /></button>} />
    <Notice>Current backend detection is keyword-based. The Kaggle-trained model has not been integrated into this API.</Notice>
    <ErrorNotice error={approvals.error} />
    <div className="category-grid">
      {categoryCards.map((item) => <article className="category-card" key={item.label}><span className={`pill ${item.tone}`}>{item.label}</span><strong>{grouped[item.label] || 0}</strong><span>{item.description}</span></article>)}
    </div>
    <Panel title="Security proposals & evidence" subtitle="Proposal records available from the backend. Confidence values are not provided by the current API.">
      {approvals.loading ? <LoadingState /> : proposals.length ? (
        <DataTable
          columns={['Document', 'Label', 'Policy decision', 'Disposition', 'Action hash']}
          rows={proposals.map((proposal) => {
            const payload = parseObject(proposal.payload)
            return [
              proposal.filename || 'Document',
              <span className={`pill ${payload.finding_label === 'SAFE' ? 'success' : payload.finding_label === 'INJECTION' ? 'danger' : 'warning'}`} key="label">{payload.finding_label || 'UNCERTAIN'}</span>,
              proposal.policy_status || 'Not specified',
              <span className={`pill ${proposal.status === 'pending' ? 'warning' : 'neutral'}`} key="status">{proposal.status}</span>,
              <code key="hash">{proposal.action_hash?.slice(0, 14) || '—'}…</code>,
            ]
          })}
        />
      ) : <EmptyState icon={ShieldAlert} title="No proposals recorded" text="Resume analysis proposals will appear here." />}
    </Panel>
  </>
}

function Approvals() {
  const approvals = useEndpoint('/api/approvals', [])
  const [busyId, setBusyId] = useState('')
  const [actionError, setActionError] = useState('')
  const decide = async (id, decision) => {
    setBusyId(id)
    setActionError('')
    try {
      await api(`/api/approvals/${id}/${decision}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, comments: '' }),
      })
      await approvals.refresh()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusyId('')
    }
  }
  const items = Array.isArray(approvals.data) ? approvals.data : []
  return <>
    <PageIntro title="Pending approvals" description="Review the exact proposal and canonical hash before deciding." />
    <ErrorNotice error={actionError || approvals.error} />
    {approvals.loading ? <Panel><LoadingState /></Panel> : items.length ? (
      <div className="approval-list">
        {items.map((item) => {
          const payload = parseObject(item.payload)
          return (
            <Panel className="approval-card" key={item.id}>
              <div className="approval-top">
                <div><span className="pill neutral">{item.action_type}</span><span className={`pill ${item.status === 'pending' ? 'warning' : item.status === 'approved' ? 'success' : 'danger'}`}>{item.status}</span></div>
                <small>{item.expires_at ? `Expires ${new Date(item.expires_at).toLocaleString()}` : 'Expiry not provided'}</small>
              </div>
              <h3>{item.filename || 'Review proposal'}</h3>
              <div className="approval-details">
                <div><span>Exact action payload</span><code>{JSON.stringify(payload, null, 2)}</code></div>
                <div><span>Canonical SHA-256 action hash</span><code>{item.action_hash || 'Not available'}</code></div>
              </div>
              {item.status === 'pending' ? (
                <div className="approval-actions">
                  <button className="danger-button" disabled={busyId === item.id} onClick={() => decide(item.id, 'reject')}>{busyId === item.id ? 'Saving…' : 'Reject proposal'}</button>
                  <button className="primary" disabled={busyId === item.id} onClick={() => decide(item.id, 'approve')}>{busyId === item.id ? 'Saving…' : 'Approve exact action'}</button>
                </div>
              ) : <p className="table-footnote">This proposal has already been decided and cannot be changed.</p>}
            </Panel>
          )
        })}
      </div>
    ) : <Panel><EmptyState icon={ClipboardCheck} title="No approval requests" text="Analyzed documents will create proposals for human review." /></Panel>}
  </>
}

function AuditLogs() {
  const events = useEndpoint('/api/audit-events', [])
  const list = Array.isArray(events.data) ? events.data : []
  return <>
    <PageIntro title="Audit logs" description="Recent append-only workflow events recorded by the backend." />
    <ErrorNotice error={events.error} />
    <Panel title="Event history" subtitle={`Showing ${list.length} of up to 200 recent events`}>
      {events.loading ? <LoadingState /> : list.length ? (
        <DataTable
          columns={['Timestamp', 'Actor & role', 'Event', 'Resource', 'Details']}
          rows={list.map((event) => [
            new Date(event.created_at).toLocaleString(),
            event.actor_id || 'System',
            <strong key="type">{event.event_type}</strong>,
            `${event.resource_type || 'resource'} · ${event.resource_id?.slice(0, 8) || '—'}`,
            <code key="metadata">{JSON.stringify(parseObject(event.metadata)).slice(0, 90) || '—'}</code>,
          ])}
        />
      ) : <EmptyState icon={ReceiptText} title="No audit events" text="Backend activity will appear here." />}
    </Panel>
  </>
}

function MonitoringPage() {
  const location = useLocation()
  const history = useEndpoint('/api/monitoring?limit=200', { events: [], issues: [] })
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const events = Array.isArray(history.data?.events) ? history.data.events : []
  const issues = Array.isArray(history.data?.issues) ? history.data.issues : []

  const submitIssue = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    setSuccess('')
    try {
      await api('/api/monitoring/issues', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          description,
          route: location.pathname,
          session_id: getMonitoringSessionId(),
        }),
      })
      setTitle('')
      setDescription('')
      setSuccess('Issue report submitted to the workspace tracker.')
      await history.refresh({ showLoading: false })
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageIntro
      title="Issues & Sessions"
      description="Review reported problems and sanitized workspace session activity."
      action={<button className="secondary" onClick={() => history.refresh()}>Refresh activity</button>}
    />
    <Notice>
      Activity records page visits, API actions, and technical error types only; it does not collect form values, resumes, screenshots, passwords, or OAuth tokens. Issue reports are visible to all signed-in workspace users. Do not include candidate or other sensitive personal data.
    </Notice>
    <ErrorNotice error={error || history.error} />
    {success && <Notice tone="success">{success}</Notice>}
    <Panel title="Report an issue" subtitle="Add a concise description; email addresses and common token/secret patterns are redacted on a best-effort basis before storage.">
      <form className="form-grid monitoring-form" onSubmit={submitIssue}>
        <label>
          Issue title
          <input
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            maxLength={160}
            required
            aria-label="Issue title"
          />
        </label>
        <label className="rubric-field">
          What happened?
          <textarea
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            maxLength={5000}
            rows={5}
            required
            aria-label="Issue description"
          />
        </label>
        <div className="form-actions">
          <button className="primary" type="submit" disabled={busy || !title.trim() || !description.trim()}>
            {busy ? 'Submitting…' : 'Submit issue'}
          </button>
        </div>
      </form>
    </Panel>
    <Panel title="Reported issues" subtitle={`${issues.length} recent reports · ${history.data?.retention_days || 30}-day retention`}>
      {history.loading ? <LoadingState /> : issues.length ? (
        <DataTable
          columns={['Reported', 'Issue', 'Reporter', 'Status', 'Page']}
          rows={issues.map((issue) => [
            issue.created_at && !Number.isNaN(Date.parse(issue.created_at))
              ? new Date(issue.created_at).toLocaleString()
              : '—',
            <span className="monitoring-report" key={issue.id}>
              <strong>{issue.title}</strong><small>{issue.description}</small>
            </span>,
            issue.reporter,
            <span className="pill warning" key="status">{issue.status}</span>,
            issue.route || '—',
          ])}
        />
      ) : <EmptyState icon={AlertTriangle} title="No issues reported" text="Submit a report above when you encounter a problem." />}
    </Panel>
    <Panel title="Session activity" subtitle={`${events.length} recent events · sensitive request and form data are excluded`}>
      {history.loading ? <LoadingState /> : events.length ? (
        <DataTable
          columns={['Time', 'Session', 'User', 'Event', 'Page', 'Details']}
          rows={events.map((item) => [
            item.created_at && !Number.isNaN(Date.parse(item.created_at))
              ? new Date(item.created_at).toLocaleString()
              : '—',
            item.session_id?.slice(0, 8) || '—',
            item.actor,
            <strong key="type">{item.event_type.replaceAll('_', ' ')}</strong>,
            item.route || '—',
            item.summary || '—',
          ])}
        />
      ) : <EmptyState icon={Activity} title="No session activity yet" text="Signed-in page views and high-level actions will appear here." />}
    </Panel>
  </>
}

function Reports() {
  const summary = useEndpoint('/api/dashboard/summary', {})
  const data = summary.data || {}
  const metrics = [
    { name: 'Job postings', value: data.jobs || 0, color: '#FDBA8C' },
    { name: 'Applicants', value: data.applicants || 0, color: '#F89B9E' },
    { name: 'Resumes scanned', value: data.documentsScanned || 0, color: '#93C5FD' },
    { name: 'Pending approvals', value: data.pendingApprovals || 0, color: '#BEF264' },
  ]
  return <>
    <PageIntro title="Reports & Analytics" description="Workspace counts currently available from the demo API." />
    <Notice>Recruitment outcome, attack-category, and evaluation metrics are not yet collected by this backend.</Notice>
    <ErrorNotice error={summary.error} />
    <Panel title="Workspace activity" subtitle="Counts only; no hiring recommendations or model quality claims">
      <div className="chart report-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={metrics} margin={{ top: 12, right: 20, left: 12, bottom: 18 }}>
        <CartesianGrid vertical={false} stroke="#E2E8F0" />
        <XAxis dataKey="name" interval={0} tick={{ fontSize: 12 }} axisLine={false} tickLine={false} />
        <YAxis allowDecimals={false} axisLine={false} tickLine={false} />
        <Tooltip />
        <Bar dataKey="value" radius={[7, 7, 0, 0]} barSize={42}>{metrics.map((item) => <Cell fill={item.color} key={item.name} />)}</Bar>
      </BarChart></ResponsiveContainer></div>
    </Panel>
    <Panel title="Evaluation report review workflow" subtitle="Model evaluation reports are not connected to the app yet.">
      <EmptyState icon={BarChart3} title="No evaluation report available" text="Run the Kaggle evaluation and integrate its exported manifest before generating a report." />
    </Panel>
  </>
}

function CalendarPage() {
  return <>
    <PageIntro title="Calendar & Interview Schedule" description="Interview scheduling is shown in the design reference but is not connected to the current backend." />
    <div className="calendar-layout">
      <Panel title="Schedule" subtitle="No calendar provider connected">
        <div className="calendar-empty"><CalendarDays /><strong>Interview events will appear here</strong><span>Connect a calendar integration to manage schedules.</span></div>
      </Panel>
      <Panel title="Next steps" subtitle="Future integration">
        <div className="control-list">
          <div><CheckCircle2 /><span><strong>Recruitment records</strong><small>Applicants and job postings are available.</small></span></div>
          <div><Clock3 /><span><strong>Interview scheduling</strong><small>Calendar events are not stored by this backend.</small></span></div>
        </div>
      </Panel>
    </div>
  </>
}

function EmailSecurity() {
  const summary = useEndpoint('/api/dashboard/summary', {})
  const drafts = useEndpoint('/api/email-drafts', [])
  const applicants = useEndpoint('/api/applicants', [])
  const mailbox = useEndpoint('/api/mailbox/status', { connected: false })
  const reviewQueue = useEndpoint('/api/mailbox/review-queue', [])
  const agentRuns = useEndpoint('/api/agent/runs', [])
  const [oauthError, setOauthError] = useState('')
  const [actionError, setActionError] = useState('')
  const [applicationId, setApplicationId] = useState('')
  const [queueApplicationIds, setQueueApplicationIds] = useState({})
  const [recipient, setRecipient] = useState('')
  const [templateId, setTemplateId] = useState('follow-up')
  const [busy, setBusy] = useState(false)
  const [mailboxBusy, setMailboxBusy] = useState(false)
  const [busyQueueItem, setBusyQueueItem] = useState('')
  const [busyDraft, setBusyDraft] = useState('')
  const [createdDraft, setCreatedDraft] = useState(null)
  const [syncResult, setSyncResult] = useState(null)
  const [agentResult, setAgentResult] = useState(null)
  const [assignedResume, setAssignedResume] = useState(null)
  const [resumeAnalysis, setResumeAnalysis] = useState(null)
  const applicantList = Array.isArray(applicants.data) ? applicants.data : []
  const queueItems = Array.isArray(reviewQueue.data) ? reviewQueue.data : []
  const refreshMailboxStatus = mailbox.refresh
  const refreshReviewQueue = reviewQueue.refresh
  const refreshSummary = summary.refresh
  const refreshAgentRuns = agentRuns.refresh

  useEffect(() => {
    const timer = setInterval(() => {
      refreshMailboxStatus({ showLoading: false })
      refreshReviewQueue({ showLoading: false })
      refreshSummary({ showLoading: false })
    }, 60_000)
    return () => clearInterval(timer)
  }, [refreshMailboxStatus, refreshReviewQueue, refreshSummary, refreshAgentRuns])

  const refreshMailbox = async () => {
    await Promise.all([
      mailbox.refresh({ showLoading: false }),
      reviewQueue.refresh({ showLoading: false }),
      summary.refresh({ showLoading: false }),
      agentRuns.refresh({ showLoading: false }),
    ])
  }

  const startOAuth = async (provider) => {
    setOauthError('')
    try {
      const result = await api(`/api/oauth/${provider}/start`, {
        method: 'POST',
        credentials: 'include',
      })
      window.location.assign(result.authorization_url)
    } catch (err) {
      setOauthError(err.message)
    }
  }

  const syncMailbox = async () => {
    setMailboxBusy(true)
    setActionError('')
    setSyncResult(null)
    setAgentResult(null)
    try {
      const result = await api('/api/mailbox/gmail/sync', { method: 'POST' })
      setSyncResult(result)
      const processed = await api('/api/mailbox/agent/process', { method: 'POST' })
      setAgentResult(processed)
      const lastRun = processed.runs?.[processed.runs.length - 1]
      if (lastRun?.results?.analyse_document) {
        setResumeAnalysis(lastRun.results.analyse_document)
      }
      await refreshMailbox()
      await agentRuns.refresh()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setMailboxBusy(false)
    }
  }

  const disconnectMailbox = async () => {
    setMailboxBusy(true)
    setActionError('')
    try {
      await api('/api/mailbox/gmail', { method: 'DELETE' })
      await refreshMailbox()
      setSyncResult(null)
    } catch (err) {
      setActionError(err.message)
    } finally {
      setMailboxBusy(false)
    }
  }

  const assignResume = async (item) => {
    const targetApplicationId = queueApplicationIds[item.id]
    if (!targetApplicationId) {
      setActionError('Choose an application before assigning this resume.')
      return
    }
    setBusyQueueItem(item.id)
    setActionError('')
    setResumeAnalysis(null)
    try {
      const result = await api(`/api/mailbox/review-queue/${item.id}/assign`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ application_id: targetApplicationId }),
      })
      setAssignedResume({ ...item, ...result })
      await refreshMailbox()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusyQueueItem('')
    }
  }

  const analyzeAssignedResume = async () => {
    if (!assignedResume) return
    setBusyQueueItem(assignedResume.id)
    setActionError('')
    try {
      const result = await api(`/api/documents/${assignedResume.document_id}/analyse`, {
        method: 'POST',
      })
      setResumeAnalysis(result)
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusyQueueItem('')
    }
  }

  const createDraft = async (event) => {
    event.preventDefault()
    setBusy(true)
    setActionError('')
    setCreatedDraft(null)
    try {
      const result = await api(`/api/applications/${applicationId}/email-drafts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          template_id: templateId,
          recipient,
          context: { purpose: templateId },
        }),
      })
      setCreatedDraft(result)
      await drafts.refresh()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const approveDraft = async (draftId) => {
    setBusyDraft(draftId)
    setActionError('')
    try {
      await api(`/api/email-drafts/${draftId}/approve`, { method: 'POST' })
      await drafts.refresh()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusyDraft('')
    }
  }

  return <>
    <PageIntro title="Email Security" description="Authorized mailbox ingestion, automatic matched applicant creation, signed webhooks, and approved email drafts." />
    <ErrorNotice error={actionError || oauthError || summary.error || drafts.error || applicants.error || mailbox.error || reviewQueue.error} />
    <div className="stats-grid">
      <Metric label="Queued mail" value={summary.data?.queuedMail ?? 0} icon={Mail} tone="blue" />
      <Metric label="Pending drafts" value={summary.data?.pendingEmailDrafts ?? 0} icon={ClipboardCheck} tone="amber" />
    </div>
    <Panel title="Gmail mailbox" subtitle="Read-only inbox scanning; application emails wait for recruiter review before records are created.">
      {mailbox.data?.connected
        ? <div className="settings-row"><span>Connected account</span><strong>{mailbox.data.account_email}</strong></div>
        : <Notice>Gmail is not connected. Connect the mailbox to scan inbox application emails.</Notice>}
      <div className="action-row">
        {!mailbox.data?.connected && <button className="secondary" onClick={() => startOAuth('gmail')}><Mail />Connect Gmail</button>}
        <button className="secondary" disabled={mailboxBusy} onClick={refreshMailbox}>Refresh status</button>
        {mailbox.data?.connected && <>
          <button className="primary" disabled={mailboxBusy} onClick={syncMailbox}>
            {mailboxBusy ? 'Syncing…' : 'Sync Now'}
          </button>
          <button className="secondary" disabled={mailboxBusy} onClick={disconnectMailbox}>Disconnect Gmail</button>
        </>}
      </div>
      <p className="muted">
        First sync checks the last {mailbox.data?.initial_sync_days ?? 30} days. Later syncs run every {Math.round((mailbox.data?.sync_interval_seconds ?? 900) / 60)} minutes.
        Matched role emails create applicant/application records automatically. Unmatched emails remain available for recruiter review.
        Application-related attachments up to 15 MB are stored privately and wait for manual assignment.
      </p>
      {mailbox.data?.last_sync_at && <p className="muted">Last successful sync: {new Date(mailbox.data.last_sync_at).toLocaleString()}</p>}
      {mailbox.data?.last_error && <Notice>Last sync issue: {mailbox.data.last_error}</Notice>}
      {syncResult && <Notice>
        Sync complete: {syncResult.messages_scanned ?? 0} inbox messages checked, {syncResult.application_emails_found ?? 0} application emails found,
        {` ${syncResult.job_matches_suggested ?? 0} role matches suggested, ${syncResult.attachments_queued ?? 0} attachments queued, `}
        {`${syncResult.application_emails_auto_confirmed ?? 0} application emails added, `}
        {`${syncResult.applicants_created ?? 0} applicants created, ${syncResult.applications_created ?? 0} applications created, `}
        {`${syncResult.attachments_skipped ?? 0} unsupported or oversized attachments skipped.`}
      </Notice>}
      {agentResult && <Notice>
        Agent processed {agentResult.processed ?? 0} queued resume{agentResult.processed === 1 ? '' : 's'}.
        Each resume was assigned, scanned by the detector, and analyzed by the Reader when safe.
      </Notice>}
      {agentRuns.data?.length > 0 && <div className="detail-card draft-preview">
        <h4>AI agent trace</h4>
        {agentRuns.data.slice(0, 5).map((run) => (
          <div key={run.run_id} className="agent-run">
            <div className="settings-row">
              <strong>{run.state}</strong>
              <span className="pill neutral">{run.completed_tools.join(' → ')}</span>
            </div>
            <p>
              <strong>Checkpoint:</strong> {run.run_id.slice(0, 8)}
              {' · '}<strong>Approval:</strong> {run.approval_state}
              {' · '}<strong>Retry:</strong> {run.retry_count}
            </p>
            {(run.trace || []).map((trace) => (
              <p key={`${trace.run_id}-${trace.created_at}-${trace.step}`}>
                <code>{trace.step}</code>
                {' · '}{trace.status}
                {' · '}{trace.latency_ms} ms
                {' · '}<small>input {trace.input_hash.slice(0, 12)} / output {trace.output_hash.slice(0, 12)}</small>
              </p>
            ))}
          </div>
        ))}
      </div>}
      {assignedResume && <div className="detail-card draft-preview">
        <h4>Resume assigned to an application</h4>
        <p>{assignedResume.filename} · {assignedResume.subject || 'No email subject'}</p>
        <div className="form-actions">
          <button className="primary" disabled={busyQueueItem === assignedResume.id || Boolean(resumeAnalysis)} onClick={analyzeAssignedResume}>
            {busyQueueItem === assignedResume.id ? 'Analyzing…' : 'Analyze resume'}
          </button>
        </div>
      </div>}
      {resumeAnalysis && <Notice>
        Analysis complete: {resumeAnalysis.overall}; weighted rubric evidence coverage {resumeAnalysis.ats?.score ?? 0}%.
        This is evidence coverage, not candidate quality or a hiring recommendation.
      </Notice>}
      {resumeAnalysis?.findings?.length > 0 && <div className="detail-card draft-preview">
        <h4>Detector findings and source locations</h4>
        {resumeAnalysis.findings.map((finding) => (
          <p key={finding.id}>
            <strong>{finding.label}</strong> · score {Number(finding.score).toFixed(2)}
            {' '}· page {finding.page}, chunk {finding.chunk}
            {finding.start_char != null && `, characters ${finding.start_char}-${finding.end_char}`}
            <br />
            <small>{finding.evidence}</small>
            {finding.source_excerpt && <blockquote>{finding.source_excerpt}</blockquote>}
          </p>
        ))}
      </div>}
    </Panel>
    <Panel title="Resume attachment review queue" subtitle="Review the email details, choose the application, then explicitly assign each attachment.">
      {!queueItems.length
        ? <Notice>No resume attachments are waiting for review.</Notice>
        : queueItems.map((item) => (
          <div className="draft-preview" key={item.id}>
            <div className="settings-row"><strong>{item.filename}</strong><span className="pill neutral">Needs assignment</span></div>
            <p><strong>From:</strong> {item.sender || 'Unknown sender'} · <strong>Subject:</strong> {item.subject || 'No subject'}</p>
            <p><strong>Received:</strong> {item.received_at ? new Date(item.received_at).toLocaleString() : 'Unknown'}</p>
            <div className="form-actions">
              <select
                aria-label={`Application for ${item.filename}`}
                value={queueApplicationIds[item.id] || ''}
                onChange={(event) => setQueueApplicationIds((current) => ({ ...current, [item.id]: event.target.value }))}
              >
                <option value="">Select an application</option>
                {applicantList.filter((person) => person.application_id).map((person) => (
                  <option key={person.application_id} value={person.application_id}>{person.name} — {person.job_title}</option>
                ))}
              </select>
              <button
                className="primary"
                disabled={busyQueueItem === item.id || !queueApplicationIds[item.id]}
                onClick={() => assignResume(item)}
              >
                {busyQueueItem === item.id ? 'Assigning…' : 'Assign resume'}
              </button>
            </div>
          </div>
        ))}
      {!applicantList.some((person) => person.application_id) && <Notice>Create an applicant and application before assigning a resume.</Notice>}
    </Panel>
    <Panel title="Webhook receiver scaffolds" subtitle="Not production-connected to provider subscription validation">
      <div className="action-row">
        <button className="secondary" onClick={() => startOAuth('microsoft')}><Mail />Microsoft 365 OAuth preview</button>
      </div>
      <div className="settings-row"><span>Gmail endpoint</span><code>{API}/api/webhooks/gmail</code></div>
      <div className="settings-row"><span>Microsoft Graph endpoint</span><code>{API}/api/webhooks/microsoft</code></div>
      <Notice>These demo receivers accept the configured app-level HMAC and deduplicate message IDs. Microsoft mailbox synchronization and provider-native webhook validation remain unimplemented.</Notice>
    </Panel>
    <Panel title="Create a recruiter email draft" subtitle="The Writer cannot send messages or change the recipient/template. Review the exact content before approval.">
      <form className="form-grid" onSubmit={createDraft}>
        <label>Application
          <select required value={applicationId} onChange={(event) => {
            const nextId = event.target.value
            setApplicationId(nextId)
            setRecipient(applicantList.find((person) => person.application_id === nextId)?.email || '')
          }}>
            <option value="">Select an application</option>
            {applicantList.filter((person) => person.application_id).map((person) => (
              <option key={person.application_id} value={person.application_id}>{person.name} — {person.job_title}</option>
            ))}
          </select>
        </label>
        <label>Approved template
          <select value={templateId} onChange={(event) => setTemplateId(event.target.value)}>
            <option value="follow-up">Follow-up</option>
            <option value="interview">Interview invitation</option>
            <option value="status-update">Status update</option>
          </select>
        </label>
        <label>Recipient<input required type="email" value={recipient} onChange={(event) => setRecipient(event.target.value)} /></label>
        <div className="form-actions">
          <button className="primary" disabled={busy || !applicationId}>{busy ? 'Generating…' : 'Generate draft'}</button>
        </div>
      </form>
      {!applicantList.length && <Notice>Create an applicant and application before drafting an email.</Notice>}
      {createdDraft && <div className="detail-card draft-preview">
        <h4>Generated draft — approval required</h4>
        <p><strong>To:</strong> {createdDraft.recipient}</p>
        <p><strong>Subject:</strong> {createdDraft.subject}</p>
        <p>{createdDraft.body}</p>
        <small>Content hash: <code>{createdDraft.content_hash}</code></small>
      </div>}
    </Panel>
    <Panel title="Email drafts awaiting approval" subtitle="Drafts are structured and require exact-content approval before sending">
      {(drafts.data || []).length === 0
        ? <Notice>No email drafts yet.</Notice>
        : drafts.data.map((draft) => (
          <div className="draft-preview" key={draft.id}>
            <div className="settings-row"><strong>{draft.subject}</strong><span className="pill neutral">{draft.status}</span></div>
            <p><strong>To:</strong> {draft.recipient} · <strong>Template:</strong> {draft.template_id}</p>
            <p>{draft.body}</p>
            <small>Content hash: <code>{draft.content_hash}</code></small>
            {draft.status === 'pending' && <div className="form-actions">
              <button className="primary" disabled={busyDraft === draft.id} onClick={() => approveDraft(draft.id)}>
                {busyDraft === draft.id ? 'Approving…' : 'Approve this exact content'}
              </button>
            </div>}
            {draft.status === 'approved' && <Notice>Approved and audited. Sending remains disabled until a mailbox delivery provider is configured.</Notice>}
          </div>
        ))}
    </Panel>
  </>
}

function SettingsPage({ darkMode, onToggleTheme }) {
  return <>
    <PageIntro title="Settings" description="Workspace configuration and privacy boundaries for this development build." />
    <div className="settings-grid">
      <Panel title="Workspace" subtitle="Current local development profile">
        <div className="settings-row"><span>Account</span><strong>HR Administrator</strong></div>
        <div className="settings-row"><span>Environment</span><span className="pill neutral">Development</span></div>
        <div className="settings-row"><span>API endpoint</span><code>{API}</code></div>
      </Panel>
      <Panel title="Appearance" subtitle="Choose a theme for this browser.">
        <label className="appearance-setting">
          <span><strong>Dark mode</strong><small>Remember this preference on this device.</small></span>
          <input type="checkbox" checked={darkMode} onChange={onToggleTheme} aria-label="Enable dark mode" />
        </label>
      </Panel>
      <Panel title="AI pipeline & privacy boundaries" subtitle="Current implementation limits">
        <div className="control-list">
          <div><ShieldCheck /><span><strong>Document isolation</strong><small>Uploaded PDFs are stored outside the web root.</small></span></div>
          <div><ShieldCheck /><span><strong>Human review</strong><small>Security findings create proposals; they do not make hiring decisions.</small></span></div>
          <div><AlertTriangle /><span><strong>Detector status</strong><small>Backend uses a demo keyword baseline, not the Kaggle fine-tuned weights.</small></span></div>
        </div>
      </Panel>
      <Panel title="Data retention & governance" subtitle="Controls for data deletion and retention are not implemented yet.">
        <Notice>Do not upload real applicant documents to this development environment. Use synthetic or consented test data.</Notice>
      </Panel>
    </div>
  </>
}

export default App
