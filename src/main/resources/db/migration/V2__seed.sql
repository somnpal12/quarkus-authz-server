INSERT INTO users(id, username, password_hash)
VALUES (gen_random_uuid(), 'alice', '$2a$12$GrWROfXlERw.PHjauhyKd.VaE3Y3HM9yIgP3ARIFZS/RJXw/2ZWHe');

INSERT INTO clients(id, client_id, client_secret, redirect_uris, grant_types, scopes,
                    token_endpoint_auth_method, require_pkce)
VALUES (gen_random_uuid(), 'demo-client',
        '$2a$12$ihLHmtpVkhNT.qvTt/wk2uZCdwWmz20hGwSOzjKEGKRuBDRG3cvsa',
        '["http://localhost:4242/callback"]',
        '["authorization_code","refresh_token"]',
        '["openid","profile","email","read","write"]',
        'client_secret_basic', true);