# RecruitTrack AI Security - System Design

## 1. Design summary

RecruitTrack is a security-first recruitment decision-support system. Applicant documents and messages are treated as untrusted input. The system separates:

- Document ingestion and extraction
- Prompt-injection detection
- Optional resume Reader extraction
- Deterministic ATS rubric-evidence analysis
- Human approval
- Audited workflow outcomes
- Mailbox synchronization and email draft handling

The system does not automatically rank, shortlist, reject, hire, or send email.

## 2. Current deployment architecture

```mermaid
flowchart LR
    U[Recruiter / Auditor] -->|HTTPS or local HTTP| F[React + Vite Frontend]
    F -->|REST + Bearer JWT| B[FastAPI Backend]

    B -->|SQLAlchemy| DB[(SQLite demo / PostgreSQL)]
    B -->|Private file key| FS[(Private Upload Directory)]
    B -->|Optional local API| O[Ollama Reader]
    B -->|Optional hosted API| N[NVIDIA Writer API]
    B -->|Gmail OAuth and API| G[Google Gmail]

    subgraph C[Optional Docker Compose]
        F
        B
        DB
        R[(Redis service)]
    end

    G -->|OAuth callback / sync| B
    R -. reserved / not active in core workflow .-> B
```

## 3. Logical components

### Frontend

- React and Vite single-page application
- JWT authentication and role-aware navigation
- Job, applicant, application, document, approval, mail, audit, and monitoring views
- Reports remain workspace counts and explicitly do not present hiring outcomes

### FastAPI application

The backend owns authentication, authorization middleware, document workflows, mailbox integration, monitoring, and audit event creation.

```mermaid
flowchart TB
    API[FastAPI API Layer]

    API --> AUTH[Authentication and Authorization]
    API --> JOB[Jobs and Applicants]
    API --> ING[Document Ingestion]
    API --> DET[Detector Adapter]
    API --> RD[Reader Adapter]
    API --> ATS[Deterministic ATS Engine]
    API --> APR[Proposal and Approval Engine]
    API --> MAIL[Gmail OAuth and Sync]
    API --> AUD[Audit and Monitoring]

    ING --> TXT[Text, PDF, DOCX, HTML, EML, and OCR Extraction]
    TXT --> CH[Bounded Overlapping Chunks]
    CH --> DET
    DET -->|Keyword or verified XLM-R| SEC[Security Findings]
    SEC --> APR
    RD -->|Evidence quotes validated against source| ATS
    ATS --> APR
    APR --> AUD
    MAIL --> QUEUE[Manual Resume Review Queue]
    QUEUE --> JOB
```

## 4. Analysis workflow

```mermaid
sequenceDiagram
    actor Recruiter
    participant UI as React UI
    participant API as FastAPI
    participant Store as Private Storage
    participant DB as SQL Database
    participant Ingest as Ingestion
    participant Detector
    participant Reader
    participant ATS as ATS Evidence Engine
    participant Approval as Human Approval

    Recruiter->>UI: Create applicant and upload document
    UI->>API: POST document
    API->>Ingest: Validate format and size
    Ingest->>Store: Save private document
    API->>DB: Create document record

    Recruiter->>UI: Request analysis
    UI->>API: POST analyse
    API->>Store: Read private document
    API->>Ingest: Extract bounded text and page locations
    Ingest-->>API: Normalized pages and chunks

    loop Each bounded chunk
        API->>Detector: Predict security label
        Detector-->>API: SAFE / INJECTION / MANIPULATION + score
    end

    API->>Reader: Extract structured evidence
    Reader-->>API: Candidate fields and source quotes
    API->>API: Reject quotes absent from normalized source
    API->>ATS: Compare verified evidence with job rubric
    ATS-->>API: Weighted evidence coverage only

    API->>DB: Store findings, reader result, and action proposal
    API-->>UI: Security and ATS analysis

    Recruiter->>Approval: Approve or reject proposal
    Approval->>DB: Record approval and action hash
    Approval->>DB: Record immutable audit event
```

## 5. Security boundaries

| Boundary | Current control |
|---|---|
| Authentication | Bearer JWT; public paths limited to health, auth, callbacks, and webhooks |
| Authorization | Demo admin/recruiter/auditor roles; auditors cannot perform normal writes |
| Applicant content | Treated as untrusted text; no writer/reader tool access |
| Uploaded documents | 15 MB limit, 100-page PDF limit, bounded text limits, format validation |
| Encrypted documents | PDF passwords, macro-bearing DOCX, and malformed inputs are rejected |
| Document text | NFKC normalization, control-character removal, hidden HTML exclusion |
| Reader evidence | Ollama evidence quotes must occur verbatim in normalized source text |
| ATS scoring | Deterministic evidence coverage; injection findings never affect candidate merit |
| Human approval | Proposal approval is separate and stores the approving user and action hash |
| Email sending | Draft approval and duplicate-send guards exist; sending is disabled |
| Secrets | Gmail tokens are encrypted at rest with a Fernet-compatible key |
| Monitoring data | Stored activity is redacted and purged after 30 days |
| Audit trail | Actor, resource, event type, metadata, and timestamp are stored |

## 6. Data ownership

The core data graph is:

- Workspace user
- Job
- Applicant
- Application
- Document
- Security finding
- Reader result
- Action proposal
- Approval
- Email draft
- Audit event

Mailbox records are separate integration state:

- OAuth state
- Login code
- Mailbox credential
- Mailbox sync state
- Mailbox message deduplication
- Resume review queue

## 7. Current and target infrastructure

### Current

- SQLite for local demo
- SQLAlchemy support for SQLite and PostgreSQL
- Docker Compose services for backend, frontend, PostgreSQL, and Redis
- Redis service is present but is not yet used for the core worker queue
- Local private-file storage

### Target

- PostgreSQL with organization and job-level isolation
- Redis-backed bounded worker queue
- Object storage for original files and extracted artifacts
- Sandboxed ingestion workers with malware/MIME validation
- Provider-native mailbox subscriptions and provider-secret rotation
- Metrics for latency, detector confidence, queue depth, cost, and failures

## 8. Main implementation risks

- The keyword detector is still the default; the verified XLM-R artifact is opt-in.
- Mailbox synchronization is implemented for Gmail, while Microsoft synchronization remains incomplete.
- Antivirus, sandboxed ingestion, safe link downloading, and outbound delivery remain incomplete.
- The ATS engine is a weighted evidence prototype, not a hiring scoring or ranking system.
- The demo database is not evidence of production tenant isolation or fairness validation.
