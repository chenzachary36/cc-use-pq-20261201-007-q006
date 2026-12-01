CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK(id=1),
    tick INTEGER NOT NULL
) STRICT;
INSERT OR IGNORE INTO clock VALUES (1, 0);

CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY,
    tick INTEGER NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL,
    metadata TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS gateway (
    code TEXT PRIMARY KEY,
    site TEXT NOT NULL,
    label TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    key_scope TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    stream_head INTEGER NOT NULL DEFAULT 0 CHECK(stream_head >= 0),
    last_observed INTEGER NOT NULL DEFAULT 0,
    reconcile INTEGER NOT NULL DEFAULT 0 CHECK(reconcile IN (0,1)),
    active_plan INTEGER,
    FOREIGN KEY(code, active_plan) REFERENCES deployment(gateway, generation)
) STRICT;

CREATE TABLE IF NOT EXISTS segment (
    code TEXT PRIMARY KEY,
    gateway TEXT NOT NULL REFERENCES gateway(code),
    cidr TEXT NOT NULL,
    label TEXT NOT NULL,
    access TEXT,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
) STRICT;
CREATE INDEX IF NOT EXISTS segments_at_gateway ON segment(gateway, active, cidr);

CREATE TABLE IF NOT EXISTS endpoint (
    code TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    selected INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS destination (
    endpoint TEXT NOT NULL REFERENCES endpoint(code),
    revision INTEGER NOT NULL,
    fields TEXT NOT NULL,
    PRIMARY KEY (endpoint, revision)
) STRICT;

CREATE TABLE IF NOT EXISTS release (
    code TEXT PRIMARY KEY,
    recorded_at INTEGER NOT NULL,
    digest TEXT NOT NULL,
    note TEXT NOT NULL,
    spec TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS deployment (
    gateway TEXT NOT NULL REFERENCES gateway(code),
    generation INTEGER NOT NULL,
    parent INTEGER NOT NULL,
    release TEXT NOT NULL REFERENCES release(code),
    planned_at INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','applied','closed','rejected')),
    applied_at INTEGER,
    settled_at INTEGER,
    receipt_sequence INTEGER,
    review_id INTEGER NOT NULL,
    FOREIGN KEY(release,gateway,review_id) REFERENCES review(release,gateway,id),
    PRIMARY KEY(gateway, generation)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS pending_delivery ON deployment(gateway) WHERE state='pending';
CREATE UNIQUE INDEX IF NOT EXISTS current_delivery ON deployment(gateway) WHERE state='applied';

CREATE TABLE IF NOT EXISTS receipt (
    gateway TEXT NOT NULL REFERENCES gateway(code),
    sequence INTEGER NOT NULL,
    claimed_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY(gateway,sequence)
) STRICT;

CREATE TABLE IF NOT EXISTS finding (
    id INTEGER PRIMARY KEY,
    gateway TEXT NOT NULL REFERENCES gateway(code),
    sequence INTEGER NOT NULL,
    epoch INTEGER,
    observed INTEGER NOT NULL,
    segment TEXT,
    endpoint TEXT,
    access TEXT,
    code TEXT NOT NULL,
    detail TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','closed')),
    resolved_at INTEGER,
    resolution TEXT,
    UNIQUE(gateway,sequence,code)
) STRICT;
CREATE INDEX IF NOT EXISTS findings_by_state ON finding(state,id);
CREATE INDEX IF NOT EXISTS findings_by_gateway ON finding(gateway,id);

CREATE TABLE IF NOT EXISTS attribution_pending (
    gateway TEXT NOT NULL REFERENCES gateway(code),
    sequence INTEGER NOT NULL,
    observed INTEGER NOT NULL,
    actual TEXT NOT NULL CHECK(actual IN ('allow','deny')),
    flow TEXT NOT NULL,
    finding_id INTEGER REFERENCES finding(id),
    state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','resolved')),
    evidence_sequence INTEGER,
    resolved_at INTEGER,
    assessment TEXT,
    PRIMARY KEY(gateway, sequence),
    FOREIGN KEY(gateway, evidence_sequence) REFERENCES receipt(gateway, sequence)
) STRICT;
CREATE INDEX IF NOT EXISTS attribution_by_state ON attribution_pending(gateway, state, sequence);

CREATE TABLE IF NOT EXISTS review (
    release TEXT NOT NULL REFERENCES release(code),
    gateway TEXT NOT NULL REFERENCES gateway(code),
    id INTEGER NOT NULL,
    baseline INTEGER NOT NULL,
    plan_digest TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    rationale TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY(release,gateway,id)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS current_review ON review(release,gateway) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS receipt_arrival ON receipt(gateway, received_at, sequence);
CREATE INDEX IF NOT EXISTS receipt_kind ON receipt(gateway, kind, sequence);

CREATE TABLE IF NOT EXISTS checkup (
    challenge TEXT PRIMARY KEY,
    gateway TEXT NOT NULL REFERENCES gateway(code),
    issued_at INTEGER NOT NULL,
    until INTEGER NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('delivery','archive')),
    replied_at INTEGER,
    fingerprint TEXT,
    assessment TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS open_checkup ON checkup(gateway,until) WHERE replied_at IS NULL;
