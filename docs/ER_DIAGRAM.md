erDiagram
    USERS ||--o{ READER_RESULTS : "produces s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14"
    DOCUMENTS ||--o{ RESUME_REVIEW_QUEUE : "comes from s15 s16"

    ACTION_PROPOSALS ||--o{ MAILBOX_SYNC_STATE : "tracks s17 s18 s19"

    USERS {
        text id PK
        text email UK
        text password_hash
        text display_name
        text role
        text created_at
    }

    WORKSPACE_STATE {
        integer id PK
        text initialized_at
    }

    JOBS {
        text id PK
        text title
        text department
        text location
        text description
        text required_skills
        text preferred_skills
        text screening_rubric
        text status
        text created_at
    }

    APPLICANTS {
        text id PK
        text name
        text email
        text phone
        text status
        text created_at
    }

    APPLICATIONS {
        text id PK
        text applicant_id FK
        text job_id FK
        text status
        text created_at
    }

    DOCUMENTS {
        text id PK
        text application_id FK
        text storage_key
        text filename
        text sha256
        integer page_count
        text status
        text created_at
    }

    SECURITY_FINDINGS {
        text id PK
        text document_id FK
        text label
        real score
        text evidence
        integer page_no
        text created_at
    }

    READER_RESULTS {
        text id PK
        text document_id FK
        text payload
        text validation_status
        text created_at
    }

    ACTION_PROPOSALS {
        text id PK
        text document_id FK
        text application_id FK
        text action_type
        text payload
        text action_hash
        text policy_status
        text expires_at
        text status
        text created_at
    }

    APPROVALS {
        text id PK
        text proposal_id FK
        text approver_id FK
        text decision
        text action_hash
        text decided_at
    }

    EMAIL_DRAFTS {
        text id PK
        text application_id FK
        text template_id
        text recipient
        text subject
        text body
        text content_hash
        text status
        text approver_id FK
        text provider_message_id
        text created_at
    }

    AUDIT_EVENTS {
        text id PK
        text actor_id
        text event_type
        text resource_type
        text resource_id
        text metadata
        text created_at
    }

    OAUTH_STATES {
        text id PK
        text provider
        text state UK
        text redirect_uri
        text created_at
    }

    AUTH_LOGIN_CODES {
        text code_hash PK
        text email
        text expires_at
        text created_at
    }

    MAILBOX_MESSAGES {
        text id PK
        text provider
        text message_id
        text status
        text payload_hash
        text received_at
    }

    MAILBOX_CREDENTIALS {
        text provider PK
        text email
        text encrypted_tokens
        text updated_at
    }

    MAILBOX_SYNC_STATE {
        text provider PK
        text last_sync_at
        text last_attempt_at
        text last_error
        integer messages_scanned
        integer attachments_queued
        integer attachments_skipped
    }

    RESUME_REVIEW_QUEUE {
        text id PK
        text provider_message_id
        text attachment_id
        text sender
        text subject
        text filename
        text content_type
        text storage_key
        text sha256
        text received_at
        text status
        text application_id FK
        text document_id FK
        text created_at
    }

    PROCESSING_JOBS {
        text id PK
        text job_type
        text resource_id
        text status
        integer queue_depth
        text error
        text started_at
        text completed_at
    }

    MONITORING_EVENTS {
        text id PK
        text session_id
        text actor_id
        text event_type
        text route
        text summary
        text created_at
    }

    MONITORING_ISSUES {
        text id PK
        text session_id
        text reporter_id FK
        text title
        text description
        text route
        text status
        text created_at
    }