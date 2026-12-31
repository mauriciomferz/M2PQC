CREATE TABLE certificate_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    serial_number TEXT UNIQUE,
    predecessor_id TEXT
);

CREATE INDEX certificate_request_scope
    ON certificate_requests(tenant_id, requester_id);
CREATE INDEX certificate_request_predecessor
    ON certificate_requests(predecessor_id);

CREATE TABLE certificate_approvals (
    request_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(request_id, actor_id)
);

CREATE TABLE certificate_revocations (
    serial_number TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    authority_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    state TEXT NOT NULL
);

CREATE INDEX certificate_revocation_authority
    ON certificate_revocations(authority_id, state);

CREATE TABLE certificate_crl_state (
    authority_id TEXT PRIMARY KEY,
    next_number INTEGER NOT NULL
);

CREATE TABLE certificate_crl_publications (
    authority_id TEXT NOT NULL,
    crl_number INTEGER NOT NULL,
    der_ref TEXT NOT NULL,
    metadata_ref TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    next_update TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(authority_id, crl_number)
);

CREATE INDEX certificate_crl_latest
    ON certificate_crl_publications(authority_id, crl_number DESC);
