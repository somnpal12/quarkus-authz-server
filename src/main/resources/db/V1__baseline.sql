CREATE TABLE clients
(
    id                         UUID PRIMARY KEY,
    client_id                  VARCHAR(100) UNIQUE NOT NULL,
    client_secret              VARCHAR(200),                 -- null for public clients
    redirect_uris              TEXT                NOT NULL, -- JSON array
    grant_types                TEXT                NOT NULL, -- JSON array
    scopes                     TEXT                NOT NULL, -- JSON array
    token_endpoint_auth_method VARCHAR(50)         NOT NULL, -- "client_secret_basic" | "none"
    require_pkce               BOOLEAN             NOT NULL DEFAULT TRUE
);

CREATE TABLE users
(
    id            UUID PRIMARY KEY,
    username      VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(200)        NOT NULL
);

CREATE TABLE consents
(
    id        UUID PRIMARY KEY,
    user_id   UUID NOT NULL REFERENCES users (id),
    client_id UUID NOT NULL REFERENCES clients (id),
    scopes    TEXT NOT NULL, -- JSON array
    UNIQUE (user_id, client_id)
);

CREATE TABLE auth_codes
(
    code                  VARCHAR(128) PRIMARY KEY,
    client_id             UUID      NOT NULL REFERENCES clients (id),
    user_id               UUID      NOT NULL REFERENCES users (id),
    redirect_uri          TEXT      NOT NULL,
    scope                 TEXT      NOT NULL,
    code_challenge        TEXT,
    code_challenge_method VARCHAR(10),
    created_at            TIMESTAMP NOT NULL,
    expires_at            TIMESTAMP NOT NULL,
    nonce                 TEXT
);

CREATE TABLE refresh_tokens
(
    id         UUID PRIMARY KEY,
    token      VARCHAR(128) UNIQUE NOT NULL,
    client_id  UUID                NOT NULL REFERENCES clients (id),
    user_id    UUID                NOT NULL REFERENCES users (id),
    scope      TEXT                NOT NULL,
    created_at TIMESTAMP           NOT NULL,
    expires_at TIMESTAMP           NOT NULL,
    revoked    BOOLEAN             NOT NULL DEFAULT FALSE
);