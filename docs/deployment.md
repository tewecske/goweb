# Deployment and Migration Runbook

This runbook covers deploying the server, applying migrations at startup,
rollback limits, backups, retention, and recovery from failed startup.

## Required production configuration

Production startup fails before the listener opens unless the deployment is
safe. `internal/config` returns `config.ErrUnsafeProductionConfig` when any of
these is true:

- `GOWEB_SESSION_COOKIE_SECURE` is not `true`.
- `GOWEB_PUBLIC_URL` does not use `https`.
- `GOWEB_DATABASE_URL` is unset.
- `GOWEB_SESSION_SECRET` is unset (and it must be at least 32 characters).
- Neither `GOWEB_MAIL_RELAY` nor `GOWEB_RESEND_API_KEY` is set (in every mode,
  client apps included). Mail goes through a credential-free `smtp://` or
  `smtps://` relay, or through the Resend HTTP API when the key is set (set only
  one). `GOWEB_MAIL_FROM` sets the sender (default `no-reply@` plus the public
  host); with Resend it is required and must be on a domain verified in Resend.
- Google sign-in is configured with a non-HTTPS `GOWEB_GOOGLE_REDIRECT_URL`.
- `GOWEB_AUTH_RATE_LIMIT` is above the default `10` sign-in and sign-up
  attempts per minute. Production may lower it, never raise it.
- `GOWEB_AUTH_MODE=provider` with a non-HTTPS `GOWEB_SSO_ISSUER_URL`.
- `GOWEB_AUTH_MODE=client` with a non-HTTPS `GOWEB_SSO_ISSUER_URL`,
  `GOWEB_SSO_REDIRECT_URL`, or `GOWEB_SSO_ACCOUNT_URL`. The provider's
  `GOWEB_HYDRA_ADMIN_URL` may use plain HTTP because it must only be reachable
  on a private network.

Every environment rejects `GOWEB_AUTH_MODE` settings that do not belong to the
selected mode, a `provider` or `client` mode without `GOWEB_DATABASE_URL`, and
Google sign-in on a `client` (it belongs on the provider). See
[sso-hydra-plan.md](sso-hydra-plan.md). `provider` requires `GOWEB_HYDRA_ADMIN_URL`
and `GOWEB_SSO_ISSUER_URL`; `client` requires the issuer URL, client ID, and
client secret registered in Hydra. A provider deployment answers Hydra at the fixed paths `/sso/login`,
`/sso/consent`, `/sso/logout`, and `/sso/error`; configure Hydra's `urls.login`,
`urls.consent`, `urls.logout`, and `urls.error` to those paths on the provider's
public URL. The error page maps Hydra's error code to a localized explanation
and never displays Hydra's description, hint, or debug text.

Register each client app in Hydra (see `scripts/hydra-dev-client.sh` for the
exact flags) with:

- a client name (`--name`): the provider shows it on its sign-in and sign-up
  pages as "Signing in to <name>" while a visitor is signing in to that app,
  so use the name people know the app by (plain text, at most 64 characters;
  anything longer, empty, or with control characters is not shown). The pages
  show no logo, because the Content-Security-Policy allows images only from the
  provider's own origin
- redirect URI `<client public URL>/en/oauth/sso/callback`
- post-logout redirect URI `<client public URL>/en/sign-in`
- back-channel logout URI `<client public URL>/oauth/sso/backchannel-logout`
  with `backchannel_logout_session_required`. Hydra must be able to reach it.
  Hydra's outbound SSRF guard only allows public addresses plus loopback,
  RFC 1918, and link-local ranges. It refuses carrier-grade NAT addresses
  (`100.64.0.0/10`, for example Tailscale), and no setting changes that.
- `skip_consent`, `skip_logout_consent`, `client_secret_basic`, and scopes
  `openid email profile`

A client app's existing local account is linked to its single sign-on identity
on first sign-in only when both the local account and the provider vouch for
the same email address (both verified); otherwise sign-in is refused with a
conflict, so resolve such accounts before switching an app to client mode.

Every environment also rejects a credential-bearing public URL, a malformed
mail relay, an invalid `GOWEB_TRUSTED_PROXY`, partially configured Google OAuth
credentials, and bootstrap administrator values in production. When enabling
Google sign-in, register the effective `GOWEB_GOOGLE_REDIRECT_URL` as an
authorized redirect URI in the Google Cloud console. See [README configuration](../README.md#configuration)
for the full variable table and the
[bootstrap administrator procedure](bootstrap-admin.md) for first-admin
provisioning. Secret values are redacted from diagnostics and must come from the
platform secret store, never from the repository.

Behind a reverse proxy, set `GOWEB_TRUSTED_PROXY` to the proxy address or
network and have the proxy append the client address to `X-Forwarded-For`.
Otherwise every client shares the proxy's per-origin sign-in and guest rate
limits, and audit records show the proxy address.

## Deployment order

1. Confirm the release build passes CI and the production environment satisfies
   the required configuration above.
2. Take a database backup (see [Backups](#backups)) and record the current
   migration version shown on `/{language}/admin/system`.
3. Build and publish the new binary from that revision:
   `go build -o bin/goweb ./cmd/web`.
4. Start the new process. Startup order is fixed:
   - `internal/config` validates the environment.
   - `internal/store` opens PostgreSQL and applies pending migrations.
   - `internal/app` composes the dependency graph and seeds the optional
     bootstrap administrator (non-production only).
   - `internal/server` opens the listener and begins accepting requests.
   - the maintenance worker starts with the signal context.
5. Poll `GET /healthz` until it returns `200`. Confirm the migration ledger on
   `/{language}/admin/system` reports the expected versions.
6. Shift traffic to the new instance. Run one instance per migration at a time;
   the runner serializes itself with a PostgreSQL advisory lock.
7. Stop the previous instance with `SIGTERM` so `internal/server` drains active
   requests, then closes registered dependencies.

## Single sign-on: hosting Ory Hydra

Apps in `provider` and `client` mode need an Ory Hydra deployment
([plan](sso-hydra-plan.md)). Local development uses `compose.yaml`; production
differs as follows.

- **Version.** Pin an exact image tag (the plan records `oryd/hydra:v26.2.0`)
  and read the release notes before upgrading. Do not run `--dev`.
- **Network.** Terminate TLS at a load balancer or gateway in front of Hydra's
  public port (`SERVE_PUBLIC_PORT`, 24444 in `deploy/`). The issuer URL must be the public HTTPS address clients
  and browsers use, exactly as configured in `GOWEB_SSO_ISSUER_URL`. The admin
  port (`SERVE_ADMIN_PORT`, 24445) must never be reachable from the internet or from client
  networks: anyone who can call it can sign in as any user. Only the provider
  deployment reaches it, through `GOWEB_HYDRA_ADMIN_URL` on a private network.
- **Database.** Give Hydra its own PostgreSQL role and database, never the
  application's. Run `hydra migrate sql up -e --yes` as a separate step before
  starting a new Hydra version; do not let several instances race to migrate.
  Start the very first deployment with a single instance, so key generation
  finishes once.
- **Configuration.** Set `urls.self.issuer`, `urls.login`, `urls.consent`,
  `urls.logout`, and `urls.error` to the issuer and the provider's public
  URL. Keep `log.leak_sensitive_values` false.
- **Secrets.** `secrets.system` and `secrets.cookie` must be long random values
  from your secret store, never the development placeholders in
  `compose.yaml`. To rotate either one, prepend the new value to its list and
  keep the old values listed so existing data stays readable: only the first
  entry encrypts, and all entries decrypt. Existing rows are not re-encrypted.
- **Signing keys.** Hydra signs ID tokens with the newest key in the
  `hydra.openid.id-token` key set and publishes all of them at
  `/.well-known/jwks.json`. Rotate with
  `hydra create jwks --endpoint <admin URL> hydra.openid.id-token --alg RS256`;
  client apps refetch the key set when they see an unknown key ID (at most
  every 30 seconds), so no client restart is needed.
- **Cleanup.** Run `hydra janitor` on a schedule to remove expired tokens and
  stale login and consent requests, for example
  `DSN=<Hydra database URL> hydra janitor -e --tokens --requests --keep-if-younger 24h`.
  It deletes in batches, is irreversible, and ran successfully against a copy of
  the development database (it removed the expired access tokens). Try it on a
  restored backup first, and see `hydra janitor --help` for the lifespans.
- **Client registration.** Register each app as described under
  [Required production configuration](#required-production-configuration).
  Client secrets are shown once, at creation.
- **Verification.** `make sso-contract` runs the Hydra contract test against a
  throwaway Hydra; the browser specs in `tests/browser/m10-sso.spec.ts` (`make
  sso-e2e`) exercise a running provider, client, and Hydra.

## Single sign-on rollout

An ordered checklist for introducing single sign-on to an existing
deployment, or starting a new app on it. Each step can be stopped and, except
where noted, reversed. Hosting details for Hydra itself are in the section
above.

1. **Prepare Hydra.** Deploy it behind TLS as described above, with a pinned
   image, its own database, and secrets from your secret store. Check that
   `https://<issuer>/.well-known/openid-configuration` reports the public
   issuer, and that the admin port is unreachable from outside.
   - Hydra refuses a plain-HTTP issuer unless `--dev` is set, so production
     needs HTTPS. Its public port itself answers plain HTTP; expose it only
     through the TLS gateway.
2. **Switch the identity deployment to `provider`.** Set
   `GOWEB_AUTH_MODE=provider`, `GOWEB_HYDRA_ADMIN_URL`, and
   `GOWEB_SSO_ISSUER_URL`, then deploy as usual: migration 12 adds one table
   and nothing else changes for existing users. Point Hydra's `urls.login`,
   `urls.consent`, `urls.logout`, and `urls.error` at the provider.
   - The new binary was checked against a database from before single sign-on
     with `GOWEB_AUTH_MODE` unset: it migrated 11 → 13 and served normally.
   - **Reverse:** unset `GOWEB_AUTH_MODE`. The table stays and is harmless.
     While the provider is back in `local` mode, revoking an account's sessions
     no longer reaches client apps, so their sessions last until they expire.
3. **Register each client app** in Hydra with its production URLs (see
   [Required production configuration](#required-production-configuration))
   and store its client secret in the platform's secret store. Make sure Hydra
   can reach the back-channel logout URL: it must be public or in a private
   range Hydra's outbound guard allows.
4. **New apps** from the template start with `GOWEB_AUTH_MODE=client`, the
   issuer, client ID, and secret. Nothing else is needed: accounts are created
   on first sign-in. Promote the app's first administrator as described in the
   [bootstrap procedure](bootstrap-admin.md#single-sign-on-deployments).
5. **Convert an existing app** (it keeps its users and data):
   1. Run the dry run with `psql` available. It reads both databases and
      writes nothing:

      ```sh
      scripts/sso-conversion-report.sh "$APP_DATABASE_URL" "$PROVIDER_DATABASE_URL"
      scripts/sso-conversion-report.sh "$APP_DATABASE_URL" "$PROVIDER_DATABASE_URL" --list
      ```

      The second form lists the email addresses that need attention, which is
      personal data.
   2. Resolve every account that is not `ready`. An account is linked on its
      first sign-in only when the app and the provider have the same email and
      both have verified it:
      - `no_provider_account`: the person has no account at the provider. They
        can sign up there, or an administrator can create the account at the
        provider (administrator-created accounts are confirmed immediately)
        with a temporary password to change afterwards.
      - `local_email_unverified`: confirm the address in the app while it is
        still in `local` mode (send a confirmation, or have an administrator
        confirm it).
      - `provider_email_unverified`: the provider account must confirm its
        email first.
      Accounts that stay unresolved are refused at sign-in rather than
      duplicated or merged.
   3. Switch the app to `client` and deploy. Linked accounts keep their ID, so
      groups, administrator rights, and all other data stay; only the
      credentials move to the provider.
   4. Set `GOWEB_SESSION_LIFETIME` short (for example `8h`), because a client
      that was down during a revocation keeps its local session until it
      expires.
   - **Reverse:** unset `GOWEB_AUTH_MODE` and the client settings. Accounts
     keep their old passwords (checked: a linked account signed in again with
     its previous password after the app returned to `local` mode). Passwords
     changed at the provider in the meantime are not copied back.
6. **Before the first production client**, run the OpenID Foundation
   conformance suite against the client app's own token handling. The suite
   plays the identity provider and tests the relying party, so it does not
   test Hydra (which is already OpenID certified). Run
   `scripts/oidc-conformance.sh up`, then `run`, then `down`. It starts the
   suite locally in Docker (<https://localhost.emobix.co.uk:8443>) and drives
   the Basic relying-party plan, the RP-Initiated Logout plan, and the
   Back-Channel Logout plan through `internal/adapter/oidc`, the same code the
   client app uses, printing one verdict per module. It is a manual check, not
   part of CI. Read the `client:` line of each module as well as the suite's
   verdict: the client never calls the userinfo endpoint, so the suite passes
   the negative modules whether or not the token was rejected, and leaves the
   positive modules waiting. Known results (October 2026): both logout plans
   pass, and the Basic plan rejects every invalid token (issuer, `sub`,
   audience, `iat`, `alg=none`, bad signature, wrong `nonce`). The client sends
   its PKCE challenge as the `nonce` and checks it, and accepts an ID token
   without a `kid` header only when the issuer's key set has exactly one key.
   The unit tests cover the same rejections with real keys.
7. **Verify** with `make sso-contract` against the pinned Hydra image, and the
   browser specs (`make sso-e2e`) against a staging stack, before each Hydra
   upgrade.

## Container deployment

One image serves every role: `GOWEB_AUTH_MODE` selects `provider`, `client`, or
`local`. The `Dockerfile` builds a static binary into a distroless, non-root
image of about 27 MB (templates, assets, translations, and migrations are
embedded). CI builds it on every run and, on pushes to `master`, publishes
`ghcr.io/<owner>/<repo>:sha-<commit sha>` and `:latest`; pin the commit tag in
production. Hydra uses its official image (`oryd/hydra`, pinned in
`deploy/run-hydra.sh`).

Each service runs as its own container on the host network, started by a
script in `deploy/` (set `CONTAINER_ENGINE=podman` for Podman):

| Script | Runs | Listens on |
| --- | --- | --- |
| `deploy/run-hydra.sh migrate\|start ENV_FILE` | Hydra | `127.0.0.1:24444` public, `127.0.0.1:24445` admin |
| `deploy/run-provider.sh start ENV_FILE` | the provider | `GOWEB_HTTP_ADDR`, for example `127.0.0.1:28080` |
| `deploy/run-client.sh start NAME ENV_FILE` | one client app | its own `GOWEB_HTTP_ADDR`, for example `127.0.0.1:28081` |
| `deploy/register-client.sh ID "Name" URL` | nothing; registers an app in Hydra | |

Everything binds to loopback. A tunnel or reverse proxy on the same host is the
only way in, which is why `GOWEB_TRUSTED_PROXY=127.0.0.1` is set (otherwise all
visitors share one client address and one rate-limit budget). Host networking
also lets the containers reach a PostgreSQL that listens on `127.0.0.1`.
Containers run read-only with all capabilities dropped. Start from the
templates in `deploy/env/`, keep the real env files outside Git (mode 600), and
supply secrets from your secret store.

Step-by-step, copy-paste instructions: `deploy/PREPARE.txt` (accounts and
one-time preparation), then `deploy/SETUP.txt` (any Linux with Docker or
Podman) or `deploy/SETUP-nix.txt` (NixOS, using the flake in the repository
root: `nixosModules.default`, options under `services.goweb`).

Order of a first deployment:

1. **PostgreSQL**: one role and database per service: the provider, each client
   app, and Hydra (never a superuser, and `REVOKE CONNECT ... FROM PUBLIC`).
2. **Hydra**: fill in `hydra.env`, run `run-hydra.sh migrate`, then `start`.
   Check `curl -H 'X-Forwarded-Proto: https' http://127.0.0.1:24444/.well-known/openid-configuration`
   returns your https issuer.
3. **Provider**: fill in `provider.env` and run `run-provider.sh start`. It
   applies its migrations at startup.
4. **First administrator**: [bootstrap-admin.md](bootstrap-admin.md).
5. **Each client app**: run
   `register-client.sh goweb-notes "Notes app" https://notes.example.com > notes.client.env`
   (the display name appears on the provider's sign-in page), add those two
   lines to the app's env file, and run `run-client.sh start notes ...`.
6. **Tunnel or proxy**: route the Hydra issuer host to `127.0.0.1:24444`, the
   provider host to the provider port, and each app host to its port. Never
   route `24445`.

Behind Cloudflare Tunnel: TLS ends at Cloudflare, so the apps need no
certificates. Cloudflare's bot or WAF rules can block Hydra's server-to-server
back-channel logout call to an app; if logout stops reaching apps, skip those
rules for `/oauth/sso/backchannel-logout`. The provider's `/admin` pages are
reachable from the internet, so consider a Cloudflare Access policy for them.
Add `Strict-Transport-Security` at Cloudflare; the app does not send it.

Checked locally: the image builds and runs; Hydra without `--dev` serves an
https issuer behind a plain-HTTP listener (it needs no extra TLS setting) and
sets `Secure` cookies; `register-client.sh` registers a client with the
expected URIs; a provider and a client container start in production mode
against scratch databases and serve their pages. The publishing job has not
run on GitHub yet.

## Startup migrations

- Migrations live in `migrations/` with sortable
  `NNNNNN_description.up.sql` names.
- Startup records installed versions in the `schema_migrations` ledger, takes a
  transaction-scoped advisory lock, and applies every pending migration inside a
  single transaction. A failure rolls the whole batch back, so the schema is
  never left half-migrated.
- Installed migrations are tracked by version and description parsed from the
  file name; a renamed, renumbered, or removed installed migration is rejected
  with `store.ErrMigrationDrift`. Drift detection keys on the file name, so
  never edit the SQL of an installed migration — add a new forward migration
  instead.
- A migration failure or drift error exits the process non-zero and the database
  handle is closed. The instance never serves requests against a partially
  migrated or drifted schema.
- The migration runner is forward-only. The repository contains only
  `.up.sql` files.

## Rollback limits

- There are no down migrations and no automatic schema rollback. Rolling back
  the binary does not revert the schema.
- An application rollback is only safe when the previous binary tolerates the
  new schema. Additive changes (new nullable columns, new tables, new indexes)
  are backward compatible; destructive changes (dropped columns, narrowed
  types, new `NOT NULL` without a default) are not.
- To undo a destructive migration, restore the pre-deployment backup into the
  target database and redeploy the matching binary. Treat this as a forward
  recovery, not a routine rollback.
- Keep migrations safe for both empty databases and existing installations, and
  include explicit backfills when a new rule needs values in existing rows.

## Backups

See [backup and retention](backup-retention.md) for the full data inventory and
backup expectations.

- Back up PostgreSQL before every deployment and before running an irreversible
  migration. Use `pg_dump` against the configured connection and store the
  artifact in the platform backup store:
  `pg_dump --format=custom "$GOWEB_DATABASE_URL" > goweb-$(date +%Y%m%dT%H%M%S).dump`.
- Restore with `pg_restore --clean --if-exists --dbname "$GOWEB_DATABASE_URL" <dump>`.
- Verify a restore into a disposable database on a schedule. A backup that has
  never been restored is not a recovery plan.
- Backups contain credentials, sessions, tokens, and account data. Encrypt them
  at rest, restrict access, and never copy them into the repository or CI
  artifacts.

## Retention

See [backup and retention](backup-retention.md) for the per-table data inventory
and cleanup behavior. Retention is enforced by the maintenance worker using
these settings:

| Variable | Default | Effect |
| --- | --- | --- |
| `GOWEB_GUEST_RETENTION` | `720h` | Removes old, empty abandoned guests. |
| `GOWEB_LOGIN_ATTEMPT_RETENTION` | `720h` | Removes old sign-in history. |
| `GOWEB_USAGE_RETENTION` | `2160h` | Removes old usage events. |

The worker runs every six hours (`service.DefaultMaintenanceInterval`) and
registers `guest_cleanup`, `token_retention`, `login_attempt_retention`,
`usage_retention`, and `rate_limit_retention`. Cleanup only removes expired, consumed, or over-age records,
and historical references are detached rather than cascading away. Current job
status and a manual "run now" action are available on
`/{language}/admin/system`; job status is live process state and never stores
credentials.

## Failure recovery

- **Unsafe or invalid configuration**: startup exits before binding the port
  with a `config` error naming the offending variables. Correct the environment
  and restart. No partial state is created.
- **Migration failure**: the batch rolls back and the process exits. Read the
  `apply migration NNNNNN` error, fix or add a forward migration, and redeploy.
  Do not edit an installed migration; add a new one.
- **Migration drift**: an already-installed migration changed on disk. Restore
  the exact released file for that version. If the change was intentional,
  revert it and ship the change as a new migration.
- **Health check unavailable**: confirm PostgreSQL reachability and that the
  process is running. Startup logs are emitted through structured `slog` with a
  request ID; they never contain credentials, tokens, query strings, or full
  URLs.
- **Data loss or bad migration**: restore the last verified backup and redeploy
  the matching binary.
- **Graceful shutdown**: send `SIGTERM`; the server stops accepting connections,
  drains in-flight requests within its shutdown timeout, then closes the
  database and other registered dependencies. Verify `GET /healthz` fails
  before terminating the instance.

## Quick reference

```sh
go build -o bin/goweb ./cmd/web
pg_dump --format=custom "$GOWEB_DATABASE_URL" > goweb-$(date +%Y%m%dT%H%M%S).dump
curl -fsS "$GOWEB_PUBLIC_URL/healthz"
```
