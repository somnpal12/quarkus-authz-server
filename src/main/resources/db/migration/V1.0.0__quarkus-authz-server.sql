
    create sequence MyEntity_SEQ start with 1 increment by 50;

    create table auth_codes (
        code varchar(255) not null,
        clientId uuid not null,
        codeChallenge varchar(255),
        codeChallengeMethod varchar(255),
        createdAt timestamp(6) with time zone not null,
        expiresAt timestamp(6) with time zone not null,
        nonce varchar(255),
        redirectUri varchar(255) not null,
        scope varchar(255) not null,
        userId uuid not null,
        primary key (code)
    );

    create table clients (
        id uuid not null,
        client_id varchar(255) not null unique,
        clientSecret varchar(255),
        grant_types varchar(255) not null,
        redirect_uris varchar(255) not null,
        require_pkce boolean not null,
        scopes varchar(255) not null,
        token_endpoint_auth_method varchar(255) not null,
        primary key (id)
    );

    create table MyEntity (
        id bigint not null,
        field varchar(255),
        primary key (id)
    );

    create table refresh_tokens (
        id uuid not null,
        clientId uuid not null,
        createdAt timestamp(6) with time zone not null,
        expiresAt timestamp(6) with time zone not null,
        revoked boolean not null,
        scope varchar(255) not null,
        token varchar(255) not null unique,
        userId uuid not null,
        primary key (id)
    );

    create table users (
        id uuid not null,
        passwordHash varchar(255) not null,
        username varchar(255) not null unique,
        primary key (id)
    );
