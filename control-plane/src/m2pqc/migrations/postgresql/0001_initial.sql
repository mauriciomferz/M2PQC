CREATE TABLE signing_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX signing_request_scope
    ON signing_requests(tenant_id, requester_id);

CREATE TABLE approvals (
    request_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(request_id, actor_id)
);

CREATE TABLE idempotency (
    actor_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    key TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(actor_id, operation, key)
);

CREATE TABLE outbox_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    available_at TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    last_error TEXT,
    UNIQUE(aggregate_id, event_type)
);

CREATE INDEX outbox_claim
    ON outbox_events(state, available_at, lease_expires_at);

CREATE INDEX outbox_aggregate
    ON outbox_events(aggregate_id, event_type);

CREATE TABLE audit_queue (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    aggregate_id TEXT,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    project TEXT,
    environment TEXT,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    published_at TEXT,
    leaf_hash TEXT,
    checkpoint_id TEXT
);

CREATE INDEX audit_pending
    ON audit_queue(state, created_at, event_id);

CREATE INDEX audit_scope
    ON audit_queue(tenant_id, created_at, event_id);
