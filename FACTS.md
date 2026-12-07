# Project context: Cloud Policy Quantum Access

CoverCrypt catalog growth supports the upstream `add_attributes` batch contract
when advertised, with a 6.2.0 single-value fallback. Verified growth responses
replace redundant authority reads; pre-write verification, durable intent,
history and KV CAS recovery remain. Native mode uses the optional batch ABI and
direct output-buffer copies. Source: `services/covercrypt_growth.py`; regression:
`security_tests/test_covercrypt_growth.py`. The corresponding upstream source
candidate is 6.2.1-beta; the Docker release default remains unchanged.

**Current contract boundary (2026-12-06):** CPQA consumes the unmodified upstream native/Vault contract. Docker defaults to the matched Vault plugin/native release package, with explicit source compilation available. Vault authority contract v1 provides large-authority storage, public-key references, read-only recovery, and encryption metadata. Consumers: `services/vault_abe_contract.py`, `services/cpabe_service.py`, and `services/version_crypto.py`. See the paired `docs/{en,vi}/covercrypt-vault-contract.md` guides.

**Vault runtime work (2026-11-17).** The production Compose path mounts a dedicated token file and requires a finite-lived `cpqa-runtime` token. Operator provisioning copies allowlisted metadata into its own KV record. CPQA can use the upstream `decrypt_with_attributes` contract with `VAULT_ABE_INTERNAL_DECRYPT=True`. The endpoint is implemented in the local library checkout and verified with a disposable image. Published-image resolution and production cutover remain separate. See `docker/docker-compose.prod.yml`, `scripts/provision_vault_runtime.py` and `docs/en/vault-runtime.md`.

The original source review was on 2026-10-25; Docker and CoverCrypt catalog behavior were reviewed again on 2026-12-06. This repository map combines source inspection with the explicitly identified runtime checks below. These checks do not guarantee that every flow works or that all cryptography has been fully verified. Paths are relative to the repository root.

## Baseline release and feature history

The released comparison baseline is **3.0.0** (`v3.0.0` and `release_note/release_3.0.0.md`). The working-tree `VERSION` is **4.0.0**. The table summarizes the four earlier release notes; current configuration and implementation limitations are recorded separately below. The upstream crypto library has its own release lifecycle.

The 4.0.0 source changelog is `release_note/release_4.0.0.md`; its presence and the
working-tree version do not establish that a release has been published.

## CI and release gates

- Crypto Agent manual builds accept `sdk_run_id` for beta native SDK artifacts
  from a successful upstream `release.yml` run using VERSION-DEV. Selection pins
  all four artifact IDs/digests and one upstream commit; stage validation checks
  the inner archive checksum and version. Cross-repository downloads use the
  `UPSTREAM_ACTIONS_TOKEN` secret (Actions/Contents read). See
  `src/crypto_agent/upstream_artifacts.py`, `prepare_upstream.py`, and
  `.github/workflows/crypto-agent.yml`. Release mode remains the default.
- Product templates, email text, Django app labels and default WebAuthn RP display
  names use **Cloud Policy Quantum Access**. This does not rename the Django app
  identifier or change RP IDs/origins. Sources: `src/templates/`,
  `src/config/settings/base.py`, `services/runtime_settings.py`, and
  `src/static/js/pqc-manager.js`.

- `.github/workflows/application-checks.yml` runs on pull requests, main pushes,
  manual dispatch and reusable calls. It runs deployment-helper tests, the
  isolated `security_tests` Django suite, browser/extension tests and Tailwind
  builds with Python 3.12 and Node 20. Test settings never load deployment `.env`.
- `.github/workflows/docker.yml` calls these checks before publishing. Its
  `scripts/check_release.py` guard requires matching tag/`VERSION` and non-empty
  release notes. One upstream release tag/digest supplies both images. Vault
  image smoke and `tests/smoke_vault_contract.py` disposable Raft integration
  (external and internal decryption modes) precede application/Vault image
  publication; the target remains Linux AMD64.
- `.github/workflows/crypto-agent-checks.yml` and `crypto-agent.yml` retain the
  Windows/Linux/Intel-Mac/Apple-silicon matrix and separate agent version/tags.
  Their browser checks use Node 20 and include agent setup; source filters cover
  the related browser and server protocol files. OS credential-store tests and
  packaged-agent verification still require their corresponding CI platforms.
- All four workflows accept manual dispatch. Manual Docker builds export verified
  images as a tar archive; agent builds upload installers; check workflows upload
  logs through `scripts/run_ci_checks.py`, preserving failed exit codes. Docker
  login/push and GitHub Release publication require tag-push events. Manual runs
  cannot publish, including when dispatched against an existing tag.

| Release note | Announced changes and implications for continued development |
| --- | --- |
| `release_note/release_2.1.0.md` | Added `USE_EXTERNAL_TLS` and local HTTP on 8080; fixed PKI signer connectivity; improved CLI/release pipelines; ClamAV rejection before encryption; enforced Linux AMD64 for native web dependencies; renamed the field-encryption setting to `MASTER_FIELD_ENCRYPTION_KEY`. |
| `release_note/release_2.2.0.md` | Moved CP-ABE/MSK operations into the Vault plugin; wrapped Redis user keys with AES-GCM/HKDF/AAD; removed plaintext field-master-key initialization backups; made engine initialization idempotent; fixed Supabase upload streams. MSK isolation claims apply to plugin mode, not the remaining ctypes branch. |
| `release_note/release_2.3.0.md` | Moved ABAC checks to AST/manual evaluation; protected SuperAdmin accounts against unauthorized modification and self-demotion/lockout; prevented self-assignment/deletion of attributes; exposed UI 403 errors; fixed master-public-key downloads. Describes WebAuthn PRF signing-key unlock and recovery. |
| `release_note/release_3.0.0.md` | Ollama AI Policy Assistant, metadata/priority and negation; dual AC17/TKN20 engines, per-file dispatch and blind-index lookups; S3/MinIO, GCS, local storage and `DB_REQUIRE_SSL`; native/plugin updates through `start.py update`. |

The 2.x quick starts still use `Cloud-Policy-Crypto-Access` and branch `feature/cloud-policy-quantum-access`; 3.0 uses `Cloud-Policy-Quantum-Access`, with non-PQC on `legacy`. Do not copy old branch-switch commands or the old `abe/` namespace into 3.0 configuration.

## Purpose and platform

The system manages and shares files using attribute policies, CP-ABE plus symmetric encryption, and PQC features. The README identifies `main` as the PQC branch. The implementation retains `ENABLE_PQC_FEATURES` for signing steps and both native/plugin deployment paths.

- Django `5.2.6`, DRF `3.15.2`, SimpleJWT `5.3.1`, PyCasbin `2.7.1`: `src/requirements.txt`.
- Docker uses Ubuntu 24.04/Python 3.12 and Node 20 for CSS builds: `docker/Dockerfile`. This describes the container environment, not support for every other Python version.
- The frontend uses Django templates, plain JavaScript, and Tailwind 4/PostCSS: `src/templates/`, `src/static/js/`, `src/theme/static_src/package.json`.
- With Nginx, Tailwind requires `npm run build` followed by `collectstatic`. Built source CSS is under `theme/static/css/dist`; served files live in the `STATIC_ROOT` volume. Nginx caches static assets for 30 days. The base template versions the `tailwind_css` URL. Production workers cache templates and must reload after base/include changes. Sources: `src/templates/base.html`, `src/config/settings/base.py`, `docker/Dockerfile`, `nginx/conf.d/django.conf.template`.
- App `VERSION` is `4.0.0`; the CSS package is `4.2.0`. The upstream latest stable release inspected on 2026-12-06 is `v6.2.0`. Docker records the selected release/digest or source commit/version in `/opt/cpqa/crypto/source.env`. These versions describe different components.
- Docker defaults to the upstream Vault release ZIP containing the matched native library and plugin. `CRYPTO_SOURCE=source` explicitly selects compilation of unmodified upstream Git HEAD. `src/lib/` and `src/vault-plugin/` do not vendor source, headers, or binaries. Sources: `docker/Dockerfile`, `docker/fetch-crypto-release.py`, `docker/build-crypto.sh`.

## Source map

| Area | Role / starting point |
| --- | --- |
| `start.py` | CLI orchestration for Compose, TLS/VPN/tunnel/AI profiles, migrations, initdata, builds/updates, and environment management |
| `src/manage.py`, `src/config/settings/` | Django entrypoint and base/development/production settings |
| `src/config/urls.py`, `src/crypto_access/urls/` | API and HTML route mounting |
| `src/crypto_access/models/` | Profiles, attributes, policies, files/versions, sessions, PKI, audits, settings, and encrypted fields |
| `src/crypto_access/serializers/`, `views/` | Domain-specific validation, API contracts, and request handling |
| `src/crypto_access/services/casbin_service.py` | AST condition evaluation, ABAC, and file authorization |
| `src/crypto_access/services/cpabe_service.py` | Lazy service, ctypes bindings, or Vault ABE plugin calls |
| `src/crypto_agent/prepare_upstream.py`, `src/crypto_agent/src/upstream.rs` | Agent shared-library preparation from GitHub releases by default or the upstream Makefile; source/hash manifests; FFI finds libraries beside the executable |
| `src/crypto_agent/src/agent.rs`, `src/crypto_agent/package_agent.py`, `src/crypto_access/services/agent_packages.py` | Chrome/Edge Native Messaging and the macOS Safari bridge share Rust request validation. Security Keys checks the agent and distributes only files matching published SHA-256 digests |
| `src/crypto_agent/safari_package.py`, `.github/workflows/crypto-agent.yml` | One workflow builds Windows/Linux and Intel/Apple-silicon Mac packages. Mac bundles Safari and Chromium with ad-hoc signing for local tests. Safari content scripts are restricted to the HTTPS origin and top frame, without relying on an Apple Team ID |
| `src/crypto_agent/package_agent.py`, `src/crypto_agent/install/`, `src/templates/accounts/keys.html` | ZIPs contain runtime, a Chromium extension with ID derived from its bundled public key, per-user setup scripts, and English instructions. Security Keys reads the release catalog and downloads through an authenticated endpoint |
| `src/crypto_agent/src/consent/`, `src/crypto_agent/build.rs`, `src/crypto_access/services/native_signing.py` | Agent 0.4.0 provides Windows Hello, macOS LocalAuthentication, and Linux polkit `auth_self` for each registration/signing operation. Linux requires the installed CPQA action, desktop authentication agent, and Secret Service. Django emits intent v2; preview still verifies persisted v1 intents. See `docs/en/crypto-agent-platform-authentication.md` |
| `.github/workflows/crypto-agent.yml`, `src/crypto_agent/merge_release.py`, `services/agent_releases.py` | CI builds four architectures on three operating systems, verifies artifact completeness, and publishes `crypto-agent-vX.Y.Z` with manifest/SHA-256. If agent support is enabled without a local catalog, Django reads a pinned GitHub release, verifies digests, and streams installers. Installers bind `CRYPTO_AGENT_ORIGIN` or `WEBAUTHN_ORIGIN`; domains do not require rebuilding |
| `models/pki.py`, migration `0034_one_active_signing_key`, `views/pki.py`, `src/static/js/crypto-agent.js` | One active signing key per user, including agent keys. The server selects the active method. Switching to the agent creates a new key (retiring the old one after proof) or imports the same key through Native Messaging while retaining its ID/certificate/recovery. Historical public records remain. The migration retains the oldest active key and retires duplicates without deleting or changing key contents |
| `src/crypto_access/services/vault_service.py` | Vault KV reads/writes and connection configuration |
| `src/crypto_access/services/storage/` | Interface, factory, and Supabase/S3/GCS/local adapters |
| `src/crypto_access/services/clamav_service.py`, `pki_service.py` | File scanning and PKI signing-service calls |
| `src/crypto_access/services/setting_service.py` | Dynamic DB settings with a 300-second cache |
| `src/crypto_access/services/ai_policy_service.py`, `src/config/prompts/` | Ollama policy-generation integration |
| `src/crypto_access/authentication.py`, `middleware/`, `permissions.py`, `decorators.py` | JWT, sessions, rate limiting, and permission enforcement |
| `src/crypto_access/signals.py` | Username normalization, attribute/profile changes, key/cache revocation, and file deletion |
| `src/static/js/files-manager.js`, `policy-builder.js`, `pqc-manager.js` | File management, policy builder, and browser cryptography |
| `docker/`, `nginx/`, `config/` | Infrastructure, reverse proxy, and configuration/certificate/key mounts |
| `scripts/` | Setup/release, Vault, relay, and plugin helpers; some have counterparts in `src/` |
| `docs/vi/`, `docs/en/`, `release_note/` | Bilingual specifications and release history, to be checked against implementation |

## Data domains

- Django `User` and `UserProfile` store identity/account status; `UserType`, `AttributeDefinition`, and `UserAttribute` represent dynamic user types and attributes. Sources: `models/base.py`, `models/attributes.py`.
- `AccessPolicy` stores `subject_condition`, resource/action, allow/deny, priority, and `cpabe_policy`, with logic to compile conditions to CP-ABE policies. Source: `models/policy.py`.
- `StorageBucket`, `UploadedFile`, `FileVersion`, and `FileAccessPolicy` store buckets, logical/physical paths, metadata, soft deletion, versions, signatures, and file/folder policy assignments. `UploadedFile.abe_scheme` selects the recorded scheme for reads, including CoverCrypt integration added after the baseline release. Sources: `models/storage.py`, migration `0030_*`.
- `UserPublicKey`, `WebAuthnCredential`, and `ActiveSession` support user keys, passkeys, and devices/sessions. Sources: `models/pki.py`, `webauthn.py`, `session.py`.
- `AccessLog` has a hash chain and quick/deep verification; `KeyRevocation` records revocations. Quick verification does not establish that every record was checked. Source: `models/audit.py`.
- Models are exported through `models/__init__.py`. Migrations include `0034_one_active_signing_key` and `0035_covercryptcatalogjob`; do not assume every deployment has applied them.

## Authorization and file flows

1. JWT middleware runs before ABAC middleware. DRF uses `CookieJWTAuthentication`, trying the Bearer header before the `access_token` cookie. Also inspect session middleware and authentication views when changing login/logout. Sources: `settings/base.py`, `authentication.py`, `middleware/jwt_middleware.py`.
2. `CasbinService._check_abac` reads active policies, sorts ascending priority, and returns the first matching policy result. Conditions use `safe_eval_condition` AST evaluation, not only `enforcer.enforce()`. `check_access` retains superuser administrative bypass; super_admin/superuser document bypass depends on `SUPER_ADMIN_REQUIRE_POLICY`. Without a bypass, an allow policy is required. There is no global rule that every deny overrides every allow regardless of priority. Source: `services/casbin_service.py`.
3. Upload resolves direct or inherited folder policies, hashes plaintext with SHA3-256, and scans with ClamAV before encryption/upload. **CP-ABE encryption occurs only with `cpabe_policy_str`**; the no-policy branch sends plaintext to storage. Do not describe every upload as ciphertext. Source: `views/storage.py`, `upload`.
4. With a policy, `CPABE_SCHEME` selects the write scheme and `ENABLE_PQC_FEATURES` selects signed or ordinary encryption. Storage receives the physical path; the DB stores metadata, versions, and signatures. Sources: `views/storage.py`, `models/storage.py`.
5. Download/preview checks file permissions and uses version metadata in `_decrypt_file_if_needed`. In Vault mode, Django can receive User SK directly as `bytes` through `generate_user_key_bytes` for immediate decryption, without cache or temporary key files; the optional `VAULT_ABE_INTERNAL_DECRYPT` path keeps ephemeral keys inside Vault. Legacy native mode retains wrapped AES-GCM caching with TTL 3600 seconds and file-based key generation. Sources: `views/storage.py`, `services/cpabe_service.py`.
6. Policy assignment may reread data, combine policies, and re-encrypt. Rename/copy/move must synchronize the DB, blind indexes, physical paths, and applicable versions. Sources: `assign_policy`, `clipboard_action`, `rename_item` in `views/storage.py`.

Although hashing is chunked, upload still calls `file.read()` for the entire plaintext. Django upload handlers have not been shown to always avoid temporary files. This review does not establish fully streaming processing, absence of plaintext on disk, or memory usage independent of file size.

## Cryptography and storage

- CoverCrypt user-key mapping accepts a partial attribute set: unrelated authority dimensions are not mandatory. Present values must match the recorded configuration, and an empty configured set is rejected. Policy satisfaction and signature verification remain enforced by native/Vault crypto. Sources: `services/cpabe_service.py`, `security_tests/test_covercrypt_configuration.py`, `security_tests/test_covercrypt_bypass.py`, `tests/smoke_crypto_image.py`.

- Native mode loads `libhybrid-pq-cp-abe.dll` on Windows or `.so` elsewhere from `CPABE_LIBRARY_DIR` (Docker: `/opt/cpqa/crypto/lib`; host fallback: `src/lib/`). The service is lazy, but its constructor calls `_ensure_keys_exist` and may access Vault/keys. Sources: `services/cpabe_service.py`, `docker/Dockerfile`.
- CoverCrypt setup JSON is generated from active enum `AttributeDefinition` records plus a bounded `user_type` dimension derived from active `UserType` codes and legacy profile choices; dimensions are not duplicated in deployment settings. `services/covercrypt_config.py` creates deterministic non-hierarchical dimensions and fingerprints the canonical JSON plus source definition versions. `GET /api/admin/covercrypt/configuration/` requires `IsSuperAdmin`; the `covercrypt_config` management command can check or explicitly persist a non-secret manifest for an operator-specified Vault keyset/mount. Sources: `services/covercrypt_config.py`, `views/covercrypt.py`, `urls/admin.py`, `management/commands/covercrypt_config.py`.
- CoverCrypt maps user attributes as `dimension::value` and compiles a bounded ABAC AST subset in `AccessPolicy._generate_covercrypt_policy`: equality, membership, `and`, `or`, and parentheses. It rejects negative comparisons because missing-attribute semantics differ, and rejects ordering/chained/unconfigured expressions. Sources: `models/policy.py`, `services/cpabe_service.py`, `serializers/policy.py`.
- `services/abe_schemes.py` centrally validates `ac17`, `tkn20`, and `covercrypt` on native and Vault backends. CoverCrypt user keys use validated `dimension::value` attributes; Vault uses `abe_covercrypt` and sends `config_json` only to setup, while native uses upstream scheme-aware buffer APIs and a temporary DB-derived config file. Native CoverCrypt MSK/PQC signing material is persisted only in Vault KV, never local backup. Per-version metadata validates the ciphertext v2 scheme tag; historical CoverCrypt versions without metadata fail closed because the header does not encode signature mode. User-key cache identity includes the verified CoverCrypt config/public-key fingerprint. Sources: `services/abe_schemes.py`, `services/cpabe_service.py`, `views/storage.py`, `services/version_crypto.py`.
- Defaults in `settings/base.py` are `USE_VAULT_ABE_PLUGIN=False`, `CPABE_SCHEME=ac17`, and `ENABLE_PQC_FEATURES=True`; `.env.example` also selects native/AC17. The 3.0 plugin path uses `abe_ac17/`, `abe_tkn20/`, public KV keys `CPABE_PK_AC17`, `CPABE_PK_TKN20`, and `/v1/abe_{scheme}/setup|genkey|encrypt|decrypt`. The release's new-file TKN20 default depends on effective configuration. Do not assume native TKN20 support matches the plugin. Sources: `scripts/vault_manager.py`, `services/cpabe_service.py`.
- Native service uses `cpabe_pk.key`, `cpabe_msk.key`, `pqc_pk.key`, and `pqc_sk.key`, with working keys in `BASE_DIR/config/keys` and a backup branch controlled by `KEYS_DIR`. Key creation/backup and legacy file APIs remain; the README is not a complete key-lifecycle description.
- Encrypted fields use AES-GCM, HKDF-SHA3-256, and HMAC-SHA3-256 blind indexes. Key lookup prefers Vault, then `MASTER_FIELD_ENCRYPTION_KEY`; `FIELD_ENCRYPTION` controls activation. Sources: `models/fields.py`, `settings/base.py`.
- Storage factory values are exactly `supabase` (default), `aws_s3`, `google_cloud_storage`, and `local_disk`. Unknown values fall back to Supabase. Storage instances are singletons. Sources: `services/storage/factory.py`, `adapters/`.
- The frontend includes liboqs JS/WASM and Argon2 assets. Version metadata contains user signatures, timestamps, and system signatures. Their presence alone does not verify end-to-end signing/verification.
- User ML-DSA signing keys differ from backend CP-ABE decryption keys. `pqc-manager.js` generates keys in WASM, uses WebAuthn PRF to unlock encrypted secret-key blobs, and supports Argon2 recovery. It locks after 30 minutes of inactivity. Biometrics/PIN unlock signing keys rather than directly signing documents. Release compatibility tables do not prove PRF support across every passkey provider/browser.
- `pqc-manager.js` lets the browser choose the passkey provider. Signing-passkey registration requires user verification and validates a 32-byte PRF assertion using the newly created credential. When recovery changes the passkey, `serializers/pki.py` requires both `credential_id` and the PRF-encrypted blob. Session-only recovery does not replace credentials. `views/pki.py` scopes `active_key` to the authenticated user. Verification: `tests/test_pqc_passkey.js` with simulated WebAuthn and API tests in `test_session_auth.py`.
- New recovery in `pqc-manager.js` samples 24 words with Web Crypto and stores `v2:<salt Base64>:<AES-GCM payload Base64>`. Argon2id uses a separate 16-byte salt, 64 MiB, three iterations, and four lanes. Legacy blobs remain readable using Argon2d and a username-derived salt. **Replace Recovery Phrase** replaces the recovery ciphertext after the user saves the new phrase; current signing keys/passkeys remain usable. Leaving the page or locking clears WASM key buffers. `tests/test_pqc_passkey.js` uses the real Argon2 bundle in a simulated browser to verify both formats.

## AI Policy Assistant in 3.0

- Routes: `GET /api/admin/ai/status/` and `POST /api/admin/ai/generate-policy/`. Both require `IsAuthenticated` and `IsSuperAdmin`; generation accepts `prompt`. Sources: `src/crypto_access/urls/admin.py`, `views/ai_assistant.py`.
- The service sends the DB attribute/user-type schema (cached 300 seconds), `src/config/prompts/ai_policy_system.md`, and the user prompt to Ollama `/api/chat`. It uses a JSON output schema and temperature 0.1, with default timeout 120 seconds and keep-alive `-1`, configurable through System Settings. The singleton reads endpoint/model/feature/timeout dynamically. Sources: `services/ai_policy_service.py`, `services/runtime_settings.py`.
- Responses contain suggested conditions, CP-ABE policy, resources/action/effect, name/description/priority/explanation, and validation. The endpoint does not save an `AccessPolicy`. Validation parses AST and tries `_generate_cpabe_policy`; it does not prove the suggestion matches intent or actual data permissions.
- The release design uses a local LLM. The actual service sends requests to configured `OLLAMA_BASE_URL`; verify the deployment URL before claiming data remains on-premise.

## Configuration and infrastructure

- Runtime configuration is managed under **System > System Settings**, restricted to active super_admin profiles. The catalog has 21 ordinary values and one SMTP secret; `SUPER_ADMIN_REQUIRE_POLICY` controls document bypass. Implementation/verification details appear in the 2026-10-25 historical tasks below and `docs/en/runtime-settings.md`.

- `BASE_DIR` is `src/`; `PROJECT_ROOT` is the repository root. `settings/base.py` loads the root `.env`. Use `.env.example` for documentation; do not read/share real secrets.
- `manage.py` defaults to `config.settings`, which selects settings using `DJANGO_ENV` (default development). Development uses `DATABASE_URL` when available, otherwise SQLite `src/db.sqlite3`.
- Production requires `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`, and `DATABASE_URL`. Do not assume Supabase: `.env.example` uses a container SQLite URL, and Compose also supports PostgreSQL. Production uses Redis with `REDIS_URL`, otherwise locmem. Source: `settings/production.py`.
- PostgreSQL `DB_REQUIRE_SSL` defaults to True; URL `sslmode=disable`/`sslmode=require` overrides the decision. This setting controls DB connections, not TLS for other services. Source: `settings/production.py`.
- Other important variables: `STORAGE_VENDOR`, backend credentials, `VAULT_ADDR`, `VAULT_SECRET_PATH`, `VAULT_TOKEN`/token file, `VAULT_CACERT`, `KEYS_DIR`, `MASTER_FIELD_ENCRYPTION_KEY`, `FIELD_ENCRYPTION`, `ENABLE_PQC_FEATURES`, `USE_VAULT_ABE_PLUGIN`, `CPABE_SCHEME`, `WEBAUTHN_*`, `PKI_SIGNER_URL`, `PKI_AUTH_TOKEN`, `AI_FEATURES_ENABLED`, and `OLLAMA_*`. Sample values are not production configuration.
- `start.py` defaults to `docker/docker-compose.yml`; `--prod` selects `docker-compose.prod.yml`. Both set `DJANGO_SETTINGS_MODULE=config.settings.production` for web, so development Compose does not mean Django development settings.
- Both Compose files use `DOCKER_IPV4_SUBNET` (default `172.30.0.0/16`) and IPv6 `fd00:dead:beef::/48` for `app-network`. The historical Docker network task below records overlap diagnosis.
- `start.py` adds `docker-compose.nossl.yml` if external TLS is disabled or certificates/keys are missing. `--vpn`, `--tunnel`, and `--ai` enable profiles. Verify paths through the CLI: Compose files live in `docker/` and use relative build/mount paths.
- The stack includes Django/Gunicorn, DB, Vault, Redis, ClamAV/TLS proxy, Nginx OQS, and a PKI signer. Ollama/TLS proxy, Cloudflared, and PQC/standard OpenVPN are selected through configuration/profiles. Sources: corresponding Compose files and Dockerfiles.
- Development `start.py initdata` initializes/unseals Vault, migrates, runs `init_data.py`, seeds policies/test users, and extracts the PQC public key. It is not read-only. The production branch requires separate operator provisioning.
- Root routes: `/admin/`, `/manage/`, `/auth/`, `/api/auth/`, `/api/storage/`, `/api/admin/`, `/api/pki/`, and `/health/`. The README mentions `/api/docs/`, but no Swagger/OpenAPI registration was found in the reviewed URL configurations.
- Base settings declare WebAuthn twice; the later declaration takes precedence and defaults to `cloudsafe.cyberfortress.local`. Application timezone is `Asia/Ho_Chi_Minh`, which differs from the user's machine configuration.
- Logging separates ECS JSON streams for `auth`, `storage`, `policy`, `user`, `attributes`, `audit`, and `system`. Production writes to `/app/logs/`. Sources: `settings/base.py`, `production.py`.

## How `start.py` actually operates

The CLI uses Python's standard library: `rtk python start.py [global flags] <command> [arguments]`. `compose_cmd` supplies `docker compose --project-directory <root>`, files, and profiles; `run` sets the root working directory. `--dev` labels the default mode; if both modes are supplied, file selection follows `args.prod`. No `--ipv4` flag exists despite the module docstring; IPv4 is the default.

| Command | Observed behavior |
| --- | --- |
| `help` or no command | Prints help. No `status` branch exists; use Compose `ps`. `-h/--help` is parsed but has no dedicated dispatch branch forcing help. |
| `setup` | Calls `scripts/setup.py`: checks Docker/Compose, copies a missing `.env`, checks certificates, and attempts OS Root CA installation. It is not read-only. |
| `build` | Compose builds web/Vault using the selected upstream release by default, or explicitly selected source. Production first runs `pull --ignore-buildable` and uses local image tags. |
| `up`, `restart` | Compose `up -d`/restart, with retries for temporary Vault errors and immediate stop on Vault-manager exit 78. Fresh bootstrap checks the key directory, waits separately up to 180 seconds for init, and atomically replaces individual files. After readiness, the CLI extracts the raw PQC root public key, optionally warms AI, and can start the Windows UDP6 relay. |
| `down` | Stops the UDP6 relay and runs Compose down without `-v`. |
| `logs` | Runs Compose `logs -f`; does not forward service/filter arguments from `rest`. |
| `makemigrations`, `migrate`, `initsettings` | Runs manage.py in `web`, forwarding arguments. `initsettings` calls `init_settings`. |
| `initdata` | Development: Vault manager -> migrate -> init_data.py -> seed_policies -> seed_test_data -> public-key extraction and optional AI warmup; prints initialized account details. Production requires separate Vault/application initialization. |
| `createsuperuser`, `shell`, `collectstatic` | Calls `create_super_admin`, Django shell, or `collectstatic --noinput` in `web`, respectively. The shell branch does not forward `rest` arguments. |
| `update` | `git pull --ff-only` -> production `pull --ignore-buildable` when selected -> Compose build using the selected crypto acquisition mode -> `up -d` -> Vault manager/public key/warmup. Build errors stop recreation. No local plugin source is overwritten. |
| `clean` | Prompts for removal of containers, DB/AI/keys+Vault/VPN/local-media volumes, and Docker system pruning. Selecting keys also removes host `vault_unseal_keys.json` and `vault_token.txt` in `KEYS_DIR`. |
| `rebuild` | Compose `down -v` -> `build --no-cache` -> `up -d`, then Vault manager/public key/warmup/relay. Can lose data; it is not a volume-preserving rebuild. |
| `vpn_client <name>` | Enables the VPN profile, runs gen-client.sh in both services, and copies `<name>_pqc.ovpn` and `<name>_classic.ovpn` to the calling directory. Containers must already be running. |
| `gencerts <path>` | Creates an output directory and runs `config/certs/generate_pq_certs_docker.sh` using `openquantumsafe/curl`. It reads `sys.argv[2]`, so preceding global flags can interfere. |
| `ai_setup` | Runs `ollama pull` in the `ollama` service using `OLLAMA_MODEL` (fallback `qwen2.5-coder:3b`); does not start the service. |

- `--ai` enables the AI profile and writes `AI_FEATURES_ENABLED=True` to `.env`; omitting it later does not reset False. Download models separately, e.g. `rtk python start.py --ai up`, then `rtk python start.py --ai ai_setup`. `warmup_ai` uses the configured keep_alive and background generation, but passes container name `ollama_server` to Compose exec instead of service name `ollama`, ignoring errors. Code presence does not establish successful warmup.
- `--vpn`/`vpn_client` writes `VPN_PROTO`: default ipv4, `--ipv6` for ipv6, `--ipv46` for dual. Flags are processed before command dispatch, so even help with `--vpn`/`--ai` can edit `.env`. `--vpn` without IP flags may reset saved configuration to ipv4.
- `--tunnel` activates only with tunnel ID/domain and required configuration/credential files. Environment variables alone do not enable the profile.
- External SSL requires true `USE_EXTERNAL_TLS` and existing certificate/key files. Selection order is `SSL_CERT_FILE`/`SSL_KEY_FILE`, then `PQC_SSL_CERT_FILE`/`PQC_SSL_KEY_FILE`, then classic defaults. This selection does not validate handshakes or certificate validity.
- The Windows UDP6 relay forwards UDP 53 to 1194 and 443 to 1195 through `scripts/udp6_relay.py`, with `.udp6_relay.log` and `.udp6_relay.pid`. It is not run on Linux/macOS.
- `start.py` invokes `web:python vault_manager.py`; both Compose files mount **`scripts/vault_manager.py`** at `/app/vault_manager.py`. The checkout's `src/vault_manager.py` is empty, so inspect the script version. Production manager initializes with five shares/threshold three and unseals initial setup; an already initialized sealed Vault later requires manual unseal. The manager confirms seal status, waits for authenticated mount readiness, and exits 1 for missing shares/tokens or engine/plugin failures. Up/restart/update/rebuild propagate manager failure. Changing `--prod`/`--dev` does not change an existing Vault's threshold.
- Docker release mode uses a remote `ADD` of GitHub release metadata, then `docker/fetch-crypto-release.py` requires the versioned Linux AMD64 Vault ZIP, verifies its GitHub SHA-256 digest, package VERSION, safe ZIP paths, and ELF architecture, and retains upstream notices. No source fallback occurs silently. `CRYPTO_RELEASE=tags/vX.Y.Z` and optional `CRYPTO_RELEASE_SHA256` pin selection. Explicit source mode uses `CRYPTO_REPOSITORY`, verifies tracked source matches HEAD, and runs upstream `make shared` then `make vault` without patches. The source checkout remains read-only and is not an implicit build dependency.
- `docker/vault/entrypoint.sh` refreshes plugin executable/native-library artifacts in the plugin volume on every start, preserving Vault data/keys. Web reads the executable to register SHA-256. The web native library lives outside `/app`; the old anonymous `/app/lib` volume was removed. Guides: `docs/en/crypto-source-build.md`, `docs/vi/crypto-source-build.md`.
- Upstream supports native and Vault CoverCrypt. Native selection uses `CPABE_SCHEME_COVERCRYPT=2`; setup reads `HCPABE_COVERCRYPT_CONFIG` and mode from the environment. Vault setup receives inline JSON/mode and replaces the authority, so it is not idempotent. Growth uses `add_dimension` and, in v6.2.0, `add_attribute`. CPQA dispatches upload, keygen, re-encryption, preview, and download using file-version metadata. Sources: paired CoverCrypt contract guides and `tests/fixtures/covercrypt-vault-contract/`.
- `rebuild` recreates the Compose command without `use_ai`, so the AI profile can be absent despite `--ai`. The CLI discrepancies above are static observations requiring separate verification/fixes; documentation review does not authorize updater, unseal, seed, or volume deletion.

## Testing, builds, and verification gaps

- Legacy Django tests live in `src/crypto_access/tests.py`, mainly health/profile checks; R01/R02 regressions are under `src/security_tests/`. Other authorization/crypto/storage flows do not have complete coverage.
- `src/pytest.ini` uses `[tool:pytest]` despite being an `.ini` file, and `testpaths = crypto_access/tests` despite the app having `tests.py`. Check configuration/collection before trusting pytest; collecting no tests does not demonstrate correctness.
- `src/tests/` includes scripts with `django.setup()`, obsolete Windows paths, seeded-user/policy dependencies, and old imports. `test_hybrid.py` changes policies on import and `test_assign_policy.py` uploads data. Do not run them against real DB/storage or collect them indiscriminately with pytest.
- Commands for isolated checks are in `AGENTS.md`. Historical verification results below describe their own scope and environment; do not treat them as current verification of every changed component or a full legacy pytest run.
- `signals.get_cache_key_id` omits the scheme component used by `_decrypt_file_if_needed`. Review this when changing revocation/cache behavior; its runtime impact was not established in the original inspection.
- `src/theme/static_src/package-lock.json` is tracked despite a `.gitignore` rule for `package-lock.json`; Docker uses `npm ci`. Do not delete it as an assumed untracked generated file.
- `scripts/build_plugin_for_docker.ps1` and `.sh` export `crypto-artifacts` to `build/crypto/`, including the matched native `.so`, plugin, notices, and source manifest. `crypto-test` explicitly compiles upstream source and runs isolated native/Go tests, exporting a success marker.
- `.github/workflows/docker.yml` resolves one upstream release/tag/digest for the Vault smoke check and both published image builds on `v*` tags. It uses the shared Dockerfile, Linux AMD64, application `VERSION`, and the `latest` alias. Production Compose builds local `cpqa-web:local` and `cpqa-vault:local` images.
- README browser/PQ-TLS requirements are documentation claims, not verified browser/certificate/handshake compatibility. For connection issues, inspect `nginx/`, actual certificates, and logs rather than treating a browser version as a guarantee.

## Historical completed work and verification

### 2026-10-25

The 23 -> 38 -> 67 -> 87 test counts describe successive task milestones, not conflicting current totals. At the strict-SuperAdmin milestone, **87 security_tests passed**; the nine Vault-manager tests belonged to a separate suite.

#### 01. Handoff documentation and release 3.0 review

- Created `AGENTS.md` for working instructions and `FACTS.md` as a project map for later agents. Compared `VERSION`, release notes 2.1.0 -> 2.2.0 -> 2.3.0 -> 3.0.0, and `start.py`; application baseline was 3.0.0. Release history and CLI analysis appear above.

#### 02. Release 3.1 readiness review

- The readiness backlog is in `docs/en/release-3.1-readiness.md`, including isolated-check results and fix priorities. Items are not considered fixed without corresponding implementation/tests.

#### 03. Docker subnet overlap fix

- Both Compose files use `DOCKER_IPV4_SUBNET` for `app-network`, default `172.30.0.0/16`, with IPv6 `fd00:dead:beef::/48`. The previous `172.20.0.0/16` overlapped the developer's `pti-portal_default` network and caused 'Pool overlaps'. Compare Docker/LAN/VPN networks before choosing a subnet; do not delete unrelated project networks.

#### 04. Nginx/application access recovery

- Nginx had lost its network attachment. Recreating only that container restored an internal HTTP 200 response from `/auth/login/`. After MISP stopped, local configuration returned to ports 80/443.

#### 05. Vault lifecycle fix and test-environment reset

- The previous Vault required three of five shares while its mounted file had only one. The user then authorized a complete test-app reset. Only project containers/volumes and the two old unseal/token files were removed. Fresh development Vault/DB initialization produced an unsealed active Vault with AC17/TKN20 mounts. No keys/tokens were recorded in documentation.

- After the test reset, migrate/initdata succeeded and seeded 10 policies, five test users, and a super admin. Login through Nginx returned 200 with cookies; test logout returned 200; ClamAV was healthy. Local `.env` used `GUNICORN_CMD_ARGS=--workers 3` because CPU-count configuration had started about 40 workers and the backend restarted during init (exit 137, without a confirmed Docker OOM flag). Supabase files were retained; only DB/Vault state and local storage volumes were reset. This verified authentication/operations, not crypto/file integration.

- `tests/test_vault_manager.py` had nine isolated tests for partial/duplicate shares, unsealed state, readiness/retry, and KV failures. `rtk python -m unittest discover -s tests -p test_vault_manager.py -v` passed all nine. Running the manager with the then-current file stopped at one of three shares with exit 1 instead of reporting false success.

#### 06. R01 - Global-policy creation through upload/assignment

- Fixed R01 in `views/storage.py` and `serializers/storage.py`: inline global-policy creation on upload/assign-policy requires `IsSuperAdmin`, ABAC `policy/*`, and `AccessPolicySerializer` validation. File-assignment rights do not grant global-policy creation. Assignment checks the target before writes; upload saves policy only during metadata persistence after scanning/encryption/upload. Both use DB transactions and reject simultaneous policy_id/create_new_policy; the old name-only creation path was removed. DB rollback does not roll back external blobs; failed-blob cleanup remains separate.

#### 07. R02 - Local-storage path boundaries

- Fixed R02 in `services/storage/adapters/local.py`: buckets must be valid single names; resolved paths stay inside their bucket under MEDIA_ROOT. The adapter rejects absolute/drive-relative/UNC paths, parent/dot segments, backslashes, ADS, NUL, symlinks/junctions, and unsafe Windows names (devices, trailing dots/spaces). Listings exclude symlinks; batch deletion validates all paths first. The backend must control the storage root; this does not prevent every race with another OS process able to modify the filesystem.

- The 23 R01/R02 regressions passed in a Linux container. Dedicated settings use in-memory SQLite, locmem cache, temporary key/media/BASE_DIR paths, no Vault connection, and mocked native crypto/ClamAV/cloud storage. Run from `src/` or `/app`: `rtk python -m django test security_tests --settings=security_tests.settings --noinput`; with the test stack, `rtk docker exec django_app python -m django test security_tests --settings=security_tests.settings --noinput`. Tests cover DRF APIs, DB rollback, temporary local files, and real symlinks. Windows syntax was tested on Linux; Windows junctions were not. Historical migrations and full crypto end-to-end flows are outside this suite.

#### 08. TKN20 bypass/keygen fix

- Fixed TKN20 bypass in `views/storage.py`, `services/tkn20_policy.py`, and `services/cpabe_service.py`. The Go bridge maps one value per label. The previous bypass combined super_admin/data_owner values and passed them through a set, causing random last-value overwrites. It now chooses one assignment satisfying and/or/not, only for an existing superuser/owner bypass, without changing DB attributes or fabricating ordinary-user rights. Cache namespace `cpabe_key_tkn20_bypass_v2_*` avoids old invalid keys.

- TKN20 keygen normalizes labels/values, rejects conflicting values for one label, and does not expand role/clearance into duplicate labels. AC17 retains hierarchy expansion. TKN20 does not thereby support every AC17 multi-value policy; simultaneous distinct values for one label have no valid assignment and are rejected.

- This milestone added 15 TKN20 bypass/keygen tests, reaching 38. A real plugin probe using synthetic in-memory data reproduced the duplicate-label issue: admin->owner decrypted `user_type:data_owner`, while owner->admin previously returned 500. The reported file had been uploaded after reset, so it did not use an old master key. After the fix, Nginx login and preview of the reported PNG returned HTTP 200, image/png, and a valid PNG signature, followed by logout. No blob, policy, or file master key was rewritten.

#### 09. Super-admin System Settings page

- Added **System > System Settings**, GET/POST `/manage/settings/`, for active users with an effective super_admin profile. Includes CSRF, no-store caching, signed revisions/row locks against stale overwrites, and audits in the same DB transaction. It is not an arbitrary `.env`/SystemSetting editor. Sources: `views/system_settings.py`, `urls/admin_pages.py`, `templates/admin/system_settings.html`.

#### 10. UI settings, SMTP/Vault, and operational limits

- At this milestone the runtime catalog managed 20 ordinary settings and one SMTP password: passkey display name; email/SMTP/TLS/timeout; AI endpoint/model/feature/keep-alive/timeout; upload size/scanner timeout/upload-download rates; and login/OTP IP-change thresholds. First save adopts deployment defaults into DB; GET does not seed. Precedence: active DB -> deployment/default. Variable classification: `docs/en/runtime-settings.md`; shared validation: `services/runtime_settings.py`.

- SMTP passwords entered in the UI are write-only, stored in Vault KV v2 at a dedicated UUID path; DB stores only `_SMTP_PASSWORD_REFERENCE`, and audits redact values. No reference uses deployment credentials; a reference plus Vault failure does not fall back. DB rollback can leave an unreferenced new Vault secret; history is not automatically deleted. Sources: `services/runtime_secrets.py`, `services/email_backend.py`.

- Both settings modes use `RuntimeEmailBackend`, defaulting to console in development and SMTP in production, with UI override. Test SMTP only connects/TLS/authenticates; it sends no mail. DB/Redis/Vault/storage infrastructure, crypto flags/trust roots, RP ID/origin, and Compose/VPN/tunnel stay in deployment. UI SMTP/AI endpoints can change, while certificate trust remains in deployment.

- SystemSetting cache TTL is 300 seconds, invalidated after commit by post-save/post-delete. Shared Redis coordinates workers; per-worker locmem can remain stale until TTL. `throttles.py` reads runtime limits; action kwargs attach storage throttles, verified by router HTTP 429 responses. Upload UI and serializer share size limits; open pages must reload for new values.

- Runtime-settings verification passed **67 security_tests** in an isolated container (38 existing plus 29 new); Django checks and the production Tailwind build passed. Browser verification over HTTPS confirmed the System menu link for super_admin. SMTP/Vault credential I/O was mocked; no real email was sent or deployed SMTP password changed.

#### 11. Strict SuperAdmin switch and blind-index policy lookup

- `SUPER_ADMIN_REQUIRE_POLICY` defaults False in Document access. True requires super_admin/Django superusers to pass general ABAC and file/folder policy, without owner/grant bypass. Browse/list respects deny priority; preview/download checks precede storage. AC17/TKN20 use real attributes and `strict_v1` caches, without reusing fabricated assignments. The flag reads DB directly to avoid stale cache; invalid active values enforce strict mode. Control-plane/settings access and ordinary-owner rights remain. Sources: `services/document_access.py`, `casbin_service.py`, `views/storage.py`, `middleware/abac_middleware.py`.

- `UploadedFile.find_by_path` uses blind indexes with field encryption; view, file-policy, and granted-user lookups share it. This fixes lost file policies caused by comparing plaintext with encrypted path columns. Strict mode denies unregistered paths and filters through the evaluator before pagination; large-dataset performance was not measured. Sources: `models/storage.py`, `views/storage.py`.

- Strict SuperAdmin brought the isolated suite to **87 tests** (20 new), covering AC17/TKN20 cache separation, metadata encrypted with real test keys, inherited/deny-priority/inactive policies, owner/grant, plaintext, unregistered paths, and form toggling without locking settings. `makemigrations --check --dry-run` reported no schema change. Native/Vault decryption remained mocked; this was not crypto integration testing.

### 2026-11-01

#### Build upstream crypto source in Docker

- Removed 261 obsolete vendored files, including native binaries, plugin source, and dependency headers/archives. `docker/Dockerfile` now fetches upstream Git HEAD and shares one crypto build across web/Vault targets. No source tag, commit, or version is hardcoded. BuildKit resolves HEAD again before using cache; an unchanged-source web rebuild completed in about 8 seconds on the development machine.
- Verified web/Vault image builds, native ctypes loading (version 6.0.0), 54 upstream CLI tests plus C++ CoverCrypt/API tests, and all seven Go backend tests, including legacy authority reads. `tests/smoke_crypto_image.py` passed signed/unsigned HTTP allow/deny checks for AC17, TKN20, and CoverCrypt, and stale plugin artifact replacement, against a disposable Vault container. Four isolated CLI update/build tests passed in `tests/test_crypto_build.py`.
- Development/production Compose configurations passed validation, including the no-external-TLS overrides; removed the web dependency on profile-only nginx and the no-TLS override's development-only Redis service name. `git diff --check` passed. Existing deployment services, keys, databases, and volumes were not changed; existing deployment ciphertext compatibility and full Django/storage/ClamAV integration were not tested.
- CoverCrypt is built in both the upstream native library and Vault plugin, and CPQA now has application-level scheme dispatch, metadata checks, configuration-bound user-key caching, and native/Vault key operations. The original build instructions are paired under `docs/en/crypto-source-build.md` and `docs/vi/crypto-source-build.md`; contract and integration planning are in the paired CoverCrypt guides. Root/module READMEs link to the build instructions. Documentation language/location conventions are recorded in `AGENTS.md`.

### 2026-11-06

#### CoverCrypt upstream contract review

- Read the local upstream v6.0.0 source, public header, Vault plugin, build Makefile, READMEs, release notes, and existing plugin tests. The built Windows DLL reports `6.0.0` and exports generic native scheme-selecting setup/keygen/encrypt/decrypt APIs; its explicit JSON setup helper is not exported, so native setup uses `HCPABE_COVERCRYPT_CONFIG` and `HCPABE_COVERCRYPT_MODE`. Source references: upstream `include/hybrid_pq_cp_abe/cpabe-scheme.h`, `include/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h`, `src/core/abe-setup.cpp`, `src/schemes/covercrypt.cpp`, `plugins/vault/vault-plugin-abe/plugin/`.
- Recorded Vault setup/genkey/encrypt/decrypt payloads, Base64 transport, dimension schema, policy and attribute syntax, modes, error categories, v2 scheme indicator, and the separation between CoverCrypt KEM mode and optional ML-DSA signatures in paired `docs/{en,vi}/covercrypt-vault-contract.md`. Setup unconditionally replaces stored authority; do not call it as an idempotent initializer. No explicit maximum dimension/attribute count was found in the inspected Rust bridge.
- The upstream root README, Vault README, binding README, and v6.0.0 release notes already document native and plugin CoverCrypt, so no upstream source documentation edit was needed. Added sanitized request/response and invalid-request fixture templates in `tests/fixtures/covercrypt-vault-contract/`; fixture JSON and Base64 sentinels parsed successfully.
- Corrected the source-build guide during the initial contract review to distinguish upstream native/plugin support from CPQA application integration as it stood then. The upstream repo's `.git` status could not be read due filesystem permission; no upstream files were changed. No upstream build or tests were rerun for that review; the inspected DLL version and exports were checked directly.

#### Fix large CoverCrypt Vault authority writes

Historical implementation, superseded by the upstream-only correction below. The application-owned patch was removed; the storage issue requires an upstream solution.

- The reported setup error was Vault rejecting a 143,631,590-byte value at the 1 MiB per-value limit. Added a build-time patch to split large serialized authority state into immutable 768 KiB chunks and a checksummed manifest, committed only after all chunks are stored; legacy single-record state remains readable. Chunk operations stay under the existing `msk/` seal-wrapped prefix. Old chunk generations are retained after switching manifests to avoid races with in-flight readers.
- Docker verifies the patch applies to the fetched upstream HEAD before building; incompatibility fails the image build. Paired Vault-contract and source-build guides document this behavior and the guarded recovery command for this failed first setup. Verified patch application against upstream HEAD `12b86f7b9b1133391f8bf2ac25b13dea4af746e6`, ran `gofmt` and Python compilation, and successfully built web/Vault Docker images. The stack was not restarted and live Vault setup was not retried; deployment data and keys remain untouched.

### 2026-11-08

#### CoverCrypt public-key request limit and interrupted metadata recovery

Historical implementation, superseded by the upstream-only correction below. Private reference/recovery endpoints were removed from the app contract; previous patched-authority data must not be silently loaded by an unmodified plugin.

- The active six-dimension schema (cardinalities 4/3/6/4/5/6) produced a 35,952,472-byte native public key, or 47,936,632 bytes in Base64. Writing this value through `VaultService.put_secret` exceeds Vault's default 33,554,432-byte HTTP request limit. Reproduced the failed write with a synthetic same-size payload against a disposable Vault; live setup had already committed the authority before the KV write failed. The previous authority-chunk patch solves plugin storage size, not this public-key HTTP/KV boundary.
- Added `docker/patches/vault-covercrypt-public-reference.patch`, applied after authority chunking. CoverCrypt public responses now return an 87-character `vault-authority-sha256:<digest>` reference; encrypt validates it against the actual stored public key before native crypto. `GET /abe_covercrypt/authority` reads existing public metadata without replacing keys or exposing MSK/signing secrets. AC17/TKN20 public responses and legacy Base64 encrypt requests remain supported. Build records the additional patch checksum in `source.env`. Sources: `docker/build-crypto.sh`, `docker/Dockerfile`, paired `docs/{en,vi}/covercrypt-vault-contract.md`.
- `services/covercrypt_public_key.py` validates legacy Base64 keys/references and their fingerprints. `services/cpabe_service.py` persists the compact reference and can reconcile an interrupted first setup through the read-only authority endpoint only when the guard, active configuration, provisioning marker, mode, public-key fingerprint and signing state agree. Missing endpoints, absent authority or mismatches fail closed without retrying setup. Existing authorities and ciphertext were not reset during this fix.
- Verified web/Vault source builds, 54 upstream native CLI checks, all eight Go backend test groups, and disposable HTTP smoke tests for signed/unsigned AC17/TKN20/CoverCrypt plus the large six-dimension CoverCrypt case. Twelve isolated Python regression tests for references/recovery/cache identity pass. Four CLI build/update tests pass. The full Python suite run at the nine-new-test stage ran 126 tests with two pre-existing fixture failures: undeclared `finance` in the CoverCrypt compiler positive case, and missing `is_new_version` in the AC17/TKN20 upload-version case. These were not changed.
- Updated the local web/Vault images after registering their matching plugin checksum, unsealed with existing shares, and recovered the original authority's metadata. A guarded live crypto probe prohibited every `/setup` call and confirmed unchanged authority reference/revision, signed decrypt allow and wrong-key deny. A separate DRF upload probe returned 201 with real ClamAV/Supabase and a signed CoverCrypt round trip; its synthetic blob was deleted and its DB writes rolled back. This does not verify browser WebAuthn/user signatures or grant missing user attributes. Web health returned 200.

#### CoverCrypt concurrent initialization and KV metadata writes

- `services/vault_service.py` now uses KV v2 revision CAS for merges, with at most eight retries for CAS conflicts only. Related fields can be committed atomically with `put_secrets`; `claim_secret` grants one durable initialization owner without lease expiry. Deleted/destroyed records and unavailable reads fail closed. CoverCrypt state bypasses per-worker caches and supports a fresh multi-field snapshot. Missing-path detection also requires KV metadata read capability; application code does not broaden deployment ACLs.
- Both native and plugin CoverCrypt acquire the guard through CAS before setup and publish their complete keyset metadata/initialized marker in one revision. Plugin recovery only reads an existing authority. Sources: `services/cpabe_service.py`, paired Vault contract guides. No master keys, ciphertext formats or authority data were reset for this change.
- Regression tests reproduced lost concurrent writes and stale worker cache before the fix. The final isolated suite passes **139/139 tests**, including 22 keyset/CAS tests. Against a disposable real Vault, eight independent processes preserved all eight concurrent updates and exactly one acquired an initialization guard; the fixture record/container were cleaned up. Fixed two existing test fixtures (undeclared `finance`, missing new-version flag); the latter exposed a real duplicate policy-link failure on repeated upload, fixed with `get_or_create` while preserving rollback regression coverage. Sources: `security_tests/test_vault_concurrency.py`, `test_covercrypt_vault_keyset.py`, `test_covercrypt_configuration.py`, `test_version_crypto.py`, `test_policy_creation.py`, `views/storage.py`.
- Rebuilt/recreated the local web service with the Python fixes; no Vault reset or plugin change was needed. Live signed crypto allow/deny passed with every setup request prohibited and authority reference/revision unchanged. DRF uploads of a synthetic file and its second version using the same policy both returned 201 through real ClamAV/Supabase, retaining two versions and one policy link. Diagnostic blobs were deleted, DB writes rolled back, and health returned 200.

#### CoverCrypt non-strict document bypass

- Fixed CoverCrypt reads that incorrectly sent incomplete real administrator attributes to keygen despite an enabled non-strict bypass. `services/covercrypt_policy.py` validates and parses dimension-qualified positive Boolean policies against the active schema, performs bounded backtracking for one consistent value per dimension, and completes unconstrained dimensions deterministically. It neither authorizes users nor writes their attributes/policies. Contradictory/unconfigured/unsupported or excessive expressions fail closed.
- `views/storage.py` only invokes this assignment for an already-permitted non-strict administrator/owner bypass. Strict administrators, including owners, still require document authorization and real attributes; ordinary users have no new bypass. CoverCrypt bypass keys use `covercrypt_bypass_v1`, separate from strict/ordinary caches and bound to the assignment, user, authority/config fingerprint and backend. Existing signature verification remains mandatory for signed versions.
- Added 15 regression tests covering the actual mapper, superuser/profile-admin/owner behavior, ordinary-user denial, strict denial before cached-key use, strict cache isolation, parser validation, contradictory policies, OR backtracking and resource bounds. Full isolated suite: **154/154 passed**. Verified the reported existing PDF through the preview view using the actual SuperAdmin and unchanged runtime flag: HTTP 200/application/pdf, with contents suppressed from tool output. No DB attribute/policy or ciphertext changes were made. Sources: `security_tests/test_covercrypt_bypass.py`, paired configuration-lifecycle guides.

#### Restore the upstream-only library boundary

- Removed the authority-chunk, public-reference and unfinished version-metadata patches from Docker build/source. The build checks tracked upstream source matches HEAD before using its Makefile and records `CRYPTO_CPQA_PATCHES=none`. A CLI regression test prevents reintroducing a patch build path. The local `Hybrid-CP-ABE-Library` checkout remains unchanged (`git status --short` clean).
- CPQA accepts actual Base64 public keys and rejects the old private reference format. It does not call an invented authority endpoint, send an unsupported `sign` flag, or require a `crypto_metadata` response. Version metadata remains an application record derived from the envelope and known authority signing state. Incomplete initialization fails closed without repeating setup; oversized public keys are rejected before KV writes with an explicit upstream-update requirement. CAS, atomic app metadata writes, bounded document bypass and upload-version fixes remain in place.
- Withdrew unfinished stages 6–9 changes that depended on a private library contract. Detailed blockers and safe treatment of existing patched test authorities are recorded in paired `covercrypt-upstream-requirements.md` guides. The correction does not reset authorities, export MSKs, convert custom persisted state or replace the running patched plugin over its data volume.
- Isolated Python regression: **158/158 passed**. CLI/build regression: **5/5 passed**. The separate unmodified-source `vault` and `crypto-test` Docker targets built successfully, including upstream native and Go tests. Disposable HTTP smoke checks passed signed/unsigned allow/deny for AC17, TKN20 and small-configuration CoverCrypt, plus stale plugin replacement. The generated manifest records upstream version `6.0.0`, resolved commit `9b95b9a63069acf67bb27157f328b3981de55c6e` and `CRYPTO_CPQA_PATCHES=none`; the commit is an observed build result, not a build pin. No claim is made that production-sized CoverCrypt works with the inspected original upstream storage/transport.

### 2026-11-14

#### Adopt upstream Vault authority contract v1 in CPQA

- `services/cpabe_service.py` and `services/vault_abe_contract.py` check Vault setup capabilities before claiming first initialization, send `create_only=true`, and verify authority identity before reconciling public KV metadata. The `covercrypt_config` command supports read-only checks and public metadata reconciliation. Recovery retains an interrupted initialization guard when Vault cannot return the authority.
- `services/version_crypto.py` validates upstream encryption metadata against the payload header and the requested authority. New Vault versions use JSON schema 2 with signature mode, keyset fingerprint and revision. `views/storage.py` verifies authority identity before using the user-key cache for these versions.
- The disposable Vault image was built from upstream commit `a75c50eee4cb00bebb95452a311a36ed292b6ce5`. Its manifest records native version `6.0.0` and `CRYPTO_CPQA_PATCHES=none`. `tests/smoke_crypto_image.py` passed signed and unsigned allow/deny for all three schemes.
- The isolated Django suite passed 163 tests. The four opt-in tests skipped in that run passed separately with `tests/smoke_vault_contract.py` on a fresh single-node Raft Vault. They exercise six signed and unsigned versions across the three schemes, historical downloads, copy, policy assignment, public metadata recovery, wrong-key rejection and an outage before storage writes. The runner uses a small CoverCrypt schema, SQLite, an in-memory blob store and a scan stub. Existing deployment ciphertext, cloud storage and live rollout are outside that verification.

#### Roll out upstream Vault authority contract v1 on the reference dev stack

- The web and Vault images report upstream commit `a75c50eee4cb00bebb95452a311a36ed292b6ce5`, native version `6.0.0`, and `CRYPTO_CPQA_PATCHES=none`. The existing Vault Raft and plugin volumes were archived while Vault was stopped. Docker lacked the original image content digests of the stopped containers, so the separately tagged fallback images are the available pre-rollout images rather than exact copies of those container images.
- Reloaded the registered plugin on `abe_ac17/`, `abe_tkn20/` and `abe_covercrypt/` using the existing Raft volume. `covercrypt_config --check-vault` verified the existing CoverCrypt authority and `--reconcile-vault` published its public metadata. An initial read of the large authority timed out, and a later verification succeeded.
- Both existing CoverCrypt versions returned HTTP 200 through Gunicorn. A synthetic upload over the deployed API with ClamAV and Supabase returned 201, took the recorded Vault signing path, and downloaded with HTTP 200 and matching bytes. The synthetic blob, rows and session were cleaned up. Real signed CoverCrypt accepted matching attributes and rejected a mismatched key. The reference database had no historical AC17/TKN20 rows for a live download check. Both schemes were covered by the isolated suite.
- Gunicorn health returned 200, and Nginx returned 200 over TLS 1.3 with `X25519MLKEM768`, hostname verification and the deployment PQ CA. The Windows Schannel curl client failed its handshake. Multi-authority routing for schema-2 history still requires an implementation and separate verification before rotating or growing the active mount.

### 2026-11-15

- `start.py clean` checks which selected Docker volumes exist, propagates removal failures, and clears host Vault credentials only after selected volumes have been removed. The regression in `tests/test_crypto_build.py` covers an in-use Vault volume and verifies the credentials survive. During diagnosis, the newly created Vault container was still mounted to the Raft volume created on 2026-11-08. Vault repeatedly panicked while checking bbolt page ordering. This does not establish the cause of the underlying page corruption.

- On the local six-dimension Vault setup, an upload hit Nginx's 60-second upstream wait while first-time CoverCrypt setup also failed near Vault's 90-second request limit. `start.py initdata` now calls `covercrypt_config --initialize-vault` after seeding dimensions when configured for CoverCrypt/Vault. The upload path requires a ready authority. `docker/vault/config.hcl` gives the Vault listener 300 seconds and the CoverCrypt setup client allows 310 seconds. The interrupted local mount was moved aside before provisioning a fresh mount. Verification used the deployed API, ClamAV, Vault and Supabase. Synthetic upload returned 201 in 17 seconds, download returned 200 with matching bytes, and the test file and records were cleaned up.

#### Audit the CoverCrypt completion checklist

- `views/storage.py` scopes user-key cache entries to the newest persisted revocation ID, so a committed revocation invalidates lookup even when attributes are unchanged. Attribute status changes in `signals.py` also record revocation. The cache still enforces scheme, backend, authorization mode and authority/config identity. This does not revoke key material outside CPQA.
- `services/version_crypto.py` rejects a plaintext metadata claim when a file version has a CP-ABE policy. Copy, rename, trash restore and policy re-encryption passed the version checks.

### 2026-11-15 — CoverCrypt rotation and version restore

- `management/commands/covercrypt_config.py --rotate-vault` promotes a separately provisioned authority through the upstream contract v1. `services/cpabe_service.py` and `services/vault_service.py` atomically publish the active manifest and record retired public authority metadata in `COVERCRYPT_AUTHORITY_HISTORY_v1`. Reads use the recorded fingerprint/revision, configuration, mount and verifier before keygen, cache access or decrypt. CoverCrypt schema 1 without an authority identity requires recovery after rotation.
- `views/storage.py` and the file history UI restore an older version with compatible policy, scheme, backend, signature state and dimensions. The endpoint checks update and read/decrypt rights, rescans plaintext in memory, then writes the source ciphertext and metadata to a separate object and version.
- The isolated Django run passed 166 security tests. All seven CPQA/Vault Raft integration tests passed separately, including signed historical reads after rotation and version restore with storage cleanup on DB failure. The plugin image smoke passed signed/unsigned allow and deny for AC17, TKN20 and CoverCrypt. The integration test uses an isolated SQLite database, in-memory blob storage and a ClamAV stub.
- 166 isolated Django tests passed. The six opt-in tests passed separately on real disposable Vault Raft with SQLite and an in-memory blob store and a ClamAV stub. The Vault image smoke passed signed/unsigned allow/deny for three schemes, contract metadata, config, and invalid requests. `.github/workflows/docker.yml` resolves the upstream revision once for smoke and both published image builds. CI publishing was not exercised. Native CoverCrypt was not part of the release verification.

## Maintaining this file


Keep background knowledge organized by topic. Historical work records use `### YYYY-MM-DD` and `#### Task name`, sharing one date heading for work on the same day. Record outcomes, source files, verification, and limits rather than conversation or detailed operation logs. Use only known dates; do not invent dates for older work.

Keep facts traceable to source. Replace resolved questions with the verified outcome and verification method. Never record assumed test results or private environment values. Update the review date only after an actual review.
