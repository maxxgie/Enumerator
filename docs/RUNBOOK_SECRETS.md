# Secret rotation runbook

Secrets covered: `SECRET_KEY` (JWT signing), database password, SSO client
secrets, API keys, `SCANNER_API_KEY`.

## JWT signing key (`SECRET_KEY`)
1. Generate a new key: `python -c "import secrets;print(secrets.token_urlsafe(48))"`.
2. Set `SECRET_KEY` in the environment/secret store; restart API workers.
3. Existing sessions become invalid (expected). Re-issue tokens via `/auth/login`.
4. Revoke old key from the secret store after 24h.

## Database password
1. `ALTER USER scanner WITH PASSWORD '...';`
2. Update `DATABASE_URL` secret; restart workers one at a time (rolling).
3. Verify `python -m scanner.main db health`.

## SSO client secrets
1. Rotate at the IdP (OIDC/SAML).
2. Update `sso.yaml`/DB `sso_configs`; no restart required for OIDC discovery.
3. Force re-login; revoke refresh tokens.

## API keys
1. List: `python -m scanner.main db stats` (or DB `api_keys`).
2. Revoke: delete the row / set `revoked_at`.
3. Issue new key for the client; update their secret store.

## Audit
- All rotations are recorded in the hash-chained audit log; verify with
  `HashChainAudit.verify_chain()` after rotation.
- Never commit secrets; use env/secret manager. `scanner.db` may contain
  password hashes — encrypt at rest and restrict file ACLs.