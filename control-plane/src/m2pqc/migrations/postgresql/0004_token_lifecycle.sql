CREATE TABLE pqc_tokens (
    jti TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    key_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    not_before BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'consumed', 'revoked')),
    version INTEGER NOT NULL CHECK (version >= 1),
    created_at BIGINT NOT NULL,
    consumed_at BIGINT,
    consumed_by TEXT,
    revoked_at BIGINT,
    revoked_by TEXT,
    revocation_reason TEXT,
    CHECK (issued_at <= not_before AND not_before < expires_at),
    CHECK (
        (state = 'active' AND consumed_at IS NULL AND revoked_at IS NULL)
        OR (state = 'consumed' AND consumed_at IS NOT NULL AND consumed_by IS NOT NULL AND revoked_at IS NULL)
        OR (state = 'revoked' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)
    )
);

CREATE INDEX pqc_token_tenant_state
    ON pqc_tokens(tenant_id, state, expires_at);
