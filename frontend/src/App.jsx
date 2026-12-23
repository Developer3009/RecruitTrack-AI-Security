import { useEffect, useState } from 'react'
import {
  LayoutDashboard, CalendarDays, Users, BriefcaseBusiness, ScanText,
  ShieldCheck, ClipboardCheck, Mail, ReceiptText, Settings, LogOut,
  UploadCloud, Search, Plus, CheckCircle2, AlertTriangle, Clock3,
  Menu, X, UserRound, Building2, ArrowRight,
} from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts'

const API = 'http://localhost:8000'

const nav = [
  { name: 'Dashboard', icon: LayoutDashboard },
  { name: 'Calendar', icon: CalendarDays },
  { name: 'Reports', icon: ReceiptText },
  { name: 'Job Listings', icon: BriefcaseBusiness },
  { name: 'Applicants', icon: Users },
  { name: 'Resume Screening', icon: ScanText },
  { name: 'AI Security Center', icon: ShieldCheck },
  { name: 'Pending Approvals', icon: ClipboardCheck },
  { name: 'Email Security', icon: Mail },
  { name: 'Audit Logs', icon: ReceiptText },
]

function App() {
  const [page, setPage] = useState('Dashboard')
  const [mobileNav, setMobileNav] = useState(false)
  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? 'open' : ''}`}>
        <div className="brand"><div className="brand-mark">R</div><span>RecruitTrack</span></div>
        <button className="nav-close" onClick={() => setMobileNav(false)} aria-label="Close navigation"><X /></button>
        <nav aria-label="Main navigation">
          {nav.slice(0, 3).map((item) => <NavGroup key={item.name} item={item} page={page} setPage={setPage} />)}
          <p className="nav-label">Recruitment</p>
          {nav.slice(3, 6).map((item) => <NavGroup key={item.name} item={item} page={page} setPage={setPage} />)}
          <p className="nav-label">AI Security</p>
          {nav.slice(6).map((item) => <NavGroup key={item.name} item={item} page={page} setPage={setPage} />)}
        </nav>
        <div className="sidebar-footer">
          <button className="nav-item" onClick={() => setPage('Settings')}><Settings /><span>Settings</span></button>
          <button className="nav-item danger" onClick={() => setPage('Dashboard')}><LogOut /><span>Log out</span></button>
        </div>
      </aside>
      {mobileNav && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
      <main>
        <header className="topbar">
          <button className="menu-button" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu /></button>
          <div><h1>{page}</h1>{page === 'Dashboard' && <span className="demo-badge">Sample data</span>}</div>
          <div className="profile"><div className="avatar">VA</div><div><strong>Vedika A.</strong><span>HR Lead</span></div></div>
        </header>
        <div className="content">
          {page === 'Dashboard' && <Dashboard />}
          {page === 'Job Listings' && <Jobs />}
          {page === 'Applicants' && <Applicants />}
          {page === 'Resume Screening' && <ResumeScreening />}
          {page === 'AI Security Center' && <SecurityCenter />}
          {page === 'Pending Approvals' && <Approvals />}
          {page === 'Audit Logs' && <AuditLogs />}
          {!['Dashboard','Job Listings','Applicants','Resume Screening','AI Security Center','Pending Approvals','Audit Logs'].includes(page) && (
            <EmptyPage title={page} />
          )}
        </div>
      </main>
    </div>
  )
}

function NavGroup({ item, page, setPage }) {
  const Icon = item.icon
  return <button className={`nav-item ${page === item.name ? 'active' : ''}`} onClick={() => setPage(item.name)}>
    <Icon /><span>{item.name}</span>
  </button>
}

async function api(path, options) {
  const response = await fetch(`${API}${path}`, options)
  if (!response.ok) throw new Error(await response.text())
  return response.json()
}

function Dashboard() {
  const [summary, setSummary] = useState({ jobs: 0, applicants: 0, pendingApprovals: 0, documentsScanned: 0 })
  useEffect(() => { api('/api/dashboard/summary').then(setSummary).catch(() => {}) }, [])
  const funnel = [
    { name: 'Applications', value: summary.applicants || 248 },
    { name: 'Screened', value: 186 },
    { name: 'Interview', value: 54 },
    { name: 'Offer', value: 16 },
  ]
  return <>
    <div className="stats-grid">
      <Stat label="Active jobs" value={summary.jobs} icon={BriefcaseBusiness} tone="blue" />
      <Stat label="Applications" value={summary.applicants || 248} icon={Users} tone="violet" />
      <Stat label="Interviews" value={24} icon={CalendarDays} tone="amber" />
      <Stat label="Pending approvals" value={summary.pendingApprovals} icon={ClipboardCheck} tone="green" />
    </div>
    <div className="dashboard-grid">
      <section className="panel">
        <div className="panel-header"><div><h2>Recruitment funnel</h2><p>Current hiring pipeline</p></div><span className="range">This month</span></div>
        <div className="chart"><ResponsiveContainer width="100%" height="100%">
          <BarChart data={funnel} layout="vertical" margin={{ left: 18, right: 18 }}>
            <XAxis type="number" hide /><YAxis type="category" dataKey="name" width={90} tick={{ fontSize: 12 }} />
            <Tooltip /><Bar dataKey="value" radius={[0, 6, 6, 0]} barSize={20}>
              {funnel.map((_, i) => <Cell key={i} fill={['#1e3a5f','#4f46e5','#d97706','#059669'][i]} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer></div>
      </section>
      <section className="panel">
        <div className="panel-header"><div><h2>AI security summary</h2><p>Documents and human reviews</p></div><ShieldCheck className="panel-icon" /></div>
        <div className="security-list">
          <div><span><CheckCircle2 />Documents scanned</span><strong>{summary.documentsScanned}</strong></div>
          <div><span><AlertTriangle />Findings</span><strong>0</strong></div>
          <div><span><Clock3 />Pending reviews</span><strong>{summary.pendingApprovals}</strong></div>
        </div>
      </section>
    </div>
  </>
}

function Stat({ label, value, icon: Icon, tone }) {
  return <article className="stat"><div className={`stat-icon ${tone}`}><Icon /></div><div><span>{label}</span><strong>{value}</strong></div></article>
}

function Jobs() {
  const [jobs, setJobs] = useState([])
  const [title, setTitle] = useState('')
  const load = () => api('/api/jobs').then(setJobs).catch(() => {})
  useEffect(load, [])
  const add = async (event) => {
    event.preventDefault()
    await api('/api/jobs', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ title, department:'Engineering', location:'Remote', required_skills:['Python','Security'] }) })
    setTitle('')
    load()
  }
  return <section className="panel wide">
    <div className="panel-header"><div><h2>Job listings</h2><p>Manage open roles and screening rubrics</p></div></div>
    <form className="inline-form" onSubmit={add}><input value={title} onChange={e=>setTitle(e.target.value)} placeholder="New role title" required /><button className="primary" type="submit"><Plus />Add job</button></form>
    <div className="job-grid">{jobs.map(job => <article className="job-card" key={job.id}><span className="status">Active</span><h3>{job.title}</h3><p><Building2 />{job.department} · {job.location}</p><div className="tag-row">{JSON.parse(job.required_skills || '[]').map(skill => <span className="tag" key={skill}>{skill}</span>)}</div></article>)}</div>
  </section>
}

function Applicants() {
  const [applicants, setApplicants] = useState([])
  useEffect(() => api('/api/applicants').then(setApplicants).catch(() => {}), [])
  return <section className="panel wide">
    <div className="panel-header"><div><h2>Applicants</h2><p>Application records and screening status</p></div><button className="primary"><Plus />Add applicant</button></div>
    {applicants.length ? <div className="table-wrap"><table><thead><tr><th>Candidate</th><th>Role</th><th>Status</th><th>Review</th></tr></thead><tbody>{applicants.map(a=><tr key={a.id}><td><strong>{a.name}</strong><span>{a.email}</span></td><td>{a.job_title || 'Unassigned'}</td><td><span className="status">New</span></td><td><button className="text-button">Open <ArrowRight /></button></td></tr>)}</tbody></table></div> :
      <div className="empty-state"><UserRound /><h3>No applicant records</h3><p>Upload a resume to create a screening record.</p></div>}
  </section>
}

function ResumeScreening() {
  const [applicationId, setApplicationId] = useState('')
  const [applications, setApplications] = useState([])
  const [analysis, setAnalysis] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api('/api/applicants').then(rows => {
      setApplications(rows)
      if (rows[0]?.application_id) setApplicationId(rows[0].application_id)
    }).catch(() => {})
  }, [])

  const upload = async (event) => {
    const file = event.target.files[0]
    if (!file) return
    setBusy(true); setError('')
    try {
      const form = new FormData()
      form.append('file', file)
      const created = await api(`/api/applications/${applicationId}/documents`, { method:'POST', body:form })
      const result = await api(`/api/documents/${created.id}/analyse`, { method:'POST' })
      setAnalysis(result)
    } catch (err) { setError(err.message.includes('404') ? 'Create an applicant/application before uploading.' : 'Upload or analysis failed.') }
    finally { setBusy(false) }
  }
  return <div className="screening-grid">
    <section className="panel upload-panel">
      <div className="panel-header"><div><h2>Upload resume</h2><p>PDF files only · maximum 15 MB</p></div></div>
      <div className="application-select">
        <label htmlFor="application">Application</label>
        <select id="application" value={applicationId} onChange={event => setApplicationId(event.target.value)}>
          <option value="">Select an application</option>
          {applications.map(applicant => <option key={applicant.application_id} value={applicant.application_id}>{applicant.name} — {applicant.job_title || 'Unassigned'}</option>)}
        </select>
      </div>
      <label className={`dropzone ${busy ? 'busy' : ''}`}>
        <UploadCloud /><strong>{busy ? 'Analyzing...' : 'Drop a PDF or browse'}</strong><span>Text extraction and security analysis run on the backend</span>
        <input type="file" accept=".pdf,application/pdf" onChange={upload} disabled={busy} />
      </label>
      {error && <div className="error-banner"><AlertTriangle />{error}</div>}
    </section>
    <section className="panel results-panel">
      <div className="panel-header"><div><h2>Screening result</h2><p>Evidence and proposed action</p></div>{analysis && <span className={`label ${analysis.overall.toLowerCase()}`}>{analysis.overall}</span>}</div>
      {!analysis ? <div className="empty-state"><ShieldCheck /><h3>Waiting for a resume</h3><p>Upload a synthetic PDF to test the security pipeline.</p></div> :
        <div className="analysis">
          <div className="finding"><h3>Security finding</h3>{analysis.findings.map((finding,i)=><div className="finding-row" key={i}><span>Page {finding.page}</span><strong>{finding.label}</strong><p>{finding.evidence}</p></div>)}</div>
          <div className="finding"><h3>Validated Reader fields</h3><div className="skill-row">{analysis.reader.skills.map(skill=><span className="tag" key={skill}>{skill}</span>)}</div></div>
          <div className="proposal"><h3>Action proposal</h3><strong>{analysis.proposal.action_type}</strong><span>{analysis.proposal.policy_status}</span></div>
        </div>}
    </section>
  </div>
}

function SecurityCenter() {
  return <div className="security-grid">
    <section className="panel"><div className="panel-header"><div><h2>Detection coverage</h2><p>Configured labels</p></div></div><div className="label-list">
      {['SAFE','INJECTION','MANIPULATION','SUSPICIOUS_FORMAT','UNCERTAIN'].map(label=><div key={label}><span className={`dot ${label.toLowerCase()}`}></span><strong>{label}</strong></div>)}
    </div></section>
    <section className="panel"><div className="panel-header"><div><h2>Fail-safe controls</h2><p>Execution barriers</p></div></div>
      <div className="control-list">
        <div><CheckCircle2 /><span><strong>Reader isolation</strong><small>No tools or credentials</small></span></div>
        <div><CheckCircle2 /><span><strong>Schema validation</strong><small>Pydantic field constraints</small></span></div>
        <div><CheckCircle2 /><span><strong>Approval binding</strong><small>Exact canonical action hash</small></span></div>
      </div>
    </section>
  </div>
}

function Approvals() {
  const [items,setItems]=useState([])
  const load=()=>api('/api/approvals').then(setItems).catch(()=>{})
  useEffect(load,[])
  const decide=async(id,decision)=>{await api(`/api/approvals/${id}/${decision}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({decision,comments:''})});load()}
  return <section className="panel wide"><div className="panel-header"><div><h2>Pending approvals</h2><p>Review exact action details before execution</p></div></div>
    {items.length ? <div className="approval-list">{items.map(item=><article className="approval-card" key={item.id}>
      <div><span className="status">{item.status}</span><h3>{item.action_type}</h3><p>{item.filename || 'Document'}</p><code>{item.action_hash?.slice(0,16)}</code></div>
      {item.status==='pending' && <div className="approval-actions"><button className="secondary" onClick={()=>decide(item.id,'reject')}>Reject</button><button className="primary" onClick={()=>decide(item.id,'approve')}>Approve</button></div>}
    </article>)}</div> : <div className="empty-state"><ClipboardCheck /><h3>No approval requests</h3><p>Analyzed documents will create policy proposals here.</p></div>}
  </section>
}

function AuditLogs() {
  const [events,setEvents]=useState([])
  useEffect(()=>api('/api/audit-events').then(setEvents).catch(()=>{}),[])
  return <section className="panel wide"><div className="panel-header"><div><h2>Audit logs</h2><p>Append-only workflow events</p></div></div>
    {events.length ? <div className="table-wrap"><table><thead><tr><th>Event</th><th>Resource</th><th>Timestamp</th></tr></thead><tbody>{events.map(e=><tr key={e.id}><td><strong>{e.event_type}</strong></td><td>{e.resource_type} · {e.resource_id.slice(0,8)}</td><td>{new Date(e.created_at).toLocaleString()}</td></tr>)}</tbody></table></div> :
      <div className="empty-state"><ReceiptText /><h3>No audit events</h3><p>Backend activity will appear here.</p></div>}
  </section>
}

function EmptyPage({ title }) {
  return <section className="panel empty-page"><div className="empty-state"><Clock3 /><h3>{title}</h3><p>This module is planned for the next project phase.</p></div></section>
}

export default App
