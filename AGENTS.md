# Instructions for AI agents working in this repository

## Read before editing

- Read [FACTS.md](FACTS.md) for architecture, configuration, limitations, and source locations.
- The released comparison baseline is **3.0.0**; the working-tree `VERSION` and source changelog target **4.0.0** (`release_note/release_4.0.0.md`). For functional changes, read the relevant release notes from 2.1.0 -> 2.2.0 -> 2.3.0 -> 3.0.0 -> 4.0.0 and compare them with `start.py`. Do not infer publication from a version file or substitute an older release's quick start/namespace for current configuration.
- Read directly relevant files before drawing conclusions. Prefer current implementation, routes, migrations, and configuration when they differ from READMEs or specifications.
- On the project owner's machine, also read `C:\Users\WanThinnn\.codex\RTK.md` if present. Its current rule requires every shell command to start with `rtk`; use `rtk proxy <command>` for unfiltered execution. This personal Windows path is not an application dependency.
- At task intake, run `rtk git status --short`. Preserve existing user changes. Do not commit, push, release, or deploy unless the task requests it.

## Implementation conventions

- The native/Vault library from `Hybrid-PQ-CP-ABE-Library` is an upstream contract that must be respected. Do not create or apply patches, modify its source/headers/ABI, add endpoints, or change its serialization inside CPQA or during Docker builds. If integration is blocked by library capabilities or limitations, report the required change in the library project; do not invent a substitute contract. The owner's local checkout for read-only comparison is `D:\Documents\ABE\Hybrid-CP-ABE-Library`. Docker defaults to the published upstream Vault release package, keeping its plugin and native library together; source compilation is an explicit opt-in.
- The backend uses Django/DRF under `src/`. Put reusable business logic in `crypto_access/services/`, validation/API contracts in serializers, and endpoints in the appropriate views and URLs.
- Models, serializers, views, and URLs are split by business domain. Check the corresponding `__init__.py` when adding or renaming exports.
- The UI uses Django templates and plain JavaScript. Do not assume React/Next.js. Edit Tailwind source in `src/theme/static_src/src/styles.css`; built CSS lives in `src/theme/static/css/dist/`.
- Create a new migration for schema changes and account for existing data. Do not rewrite historical migrations to avoid a new one.
- Keep changes small and scoped. Avoid repository-wide formatting or unrelated dependency upgrades. `src/setup.cfg` documents Python/isort conventions with a 120-character line length; verify separately whether Black reads that configuration before using it.
- Preserve compatibility between frontend, serializers, APIs, and storage backends. Use `crypto_access.services.storage.get_storage_service` instead of importing the obsolete `storage_service` module.

## Required constraints

- Runtime configuration uses the allowlist/validation in `services/runtime_settings.py`. The `/manage/settings/` UI requires an active super_admin profile, CSRF, and a revision on writes. Keep credentials and trust bootstrap in deployment configuration. SMTP secrets must be write-only and referenced through Vault via `runtime_secrets.py`; never put plaintext in SystemSetting, caches, initial form values, audits, exceptions, or logs. Connect any new setting to its actual consumer. See `docs/en/runtime-settings.md`.
- Keep authentication/session checks, application ABAC, file/folder policies, and CP-ABE decryption as separate checks. Permission at one layer does not prove permission at the others.
- Check middleware order: JWT before ABAC, specific ABAC routes before general routes. Ordinary users need an allow policy in `check_access`. Super_admin/superuser document bypass must go through `services/document_access.py` and `SUPER_ADMIN_REQUIRE_POLICY`. In strict mode, owner/grant bypass and cached keys must not override policy; never fabricate attributes for decryption. Preserve access to settings/control-plane operations so administrators can change the mode. Do not restore an old RBAC fallback from comments.
- When changing policies, attributes, or key revocation, read `signals.py`, `casbin_service.py`, and the key-cache path in `views/storage.py`. Compare scheme, user ID, attribute hash, and invalidation; do not assume existing cache keys agree.
- Preserve `UploadedFile.abe_scheme` when handling old files; do not decrypt every file using current `CPABE_SCHEME`. Distinguish native ctypes mode from Vault ABE plugin mode.
- In 3.0 plugin mode, preserve both `abe_ac17/` and `abe_tkn20/` mounts and their KV public keys. The release notes describe TKN20 for new files, but source/sample defaults still select AC17. Read effective configuration before identifying the active scheme.
- CoverCrypt catalog edits are applied as a batch through an explicit **Update CoverCrypt attributes** button. Saving attribute definitions or user assignments must not automatically call growth. Show a persistent warning while the catalog differs from the recorded authority. Other schemes skip CoverCrypt synchronization. Use upstream `add_dimension`/`add_attribute` for additions, retain verified authority history, and never rerun setup to grow an existing authority.
- The AI Policy Assistant returns suggested policies and validation. Never save/apply permissions directly from LLM output. Preserve endpoint permissions, AST checks, and CP-ABE compilation. Distinguish backend CP-ABE keys from user ML-DSA signing keys unlocked in the browser by WebAuthn PRF/recovery.
- Preserve ClamAV scanning before encryption/upload and existing signature checks. Do not skip verification or return fake success to bypass integration failures.
- Encrypted fields have separate blind indexes. Changes to storage, renaming/copying paths, or filenames must consider lookup hashes, AAD, physical paths, and versions. Do not replace blind-index queries with ordinary plaintext comparisons.
- Do not change master keys, ciphertext formats, trust roots, algorithms, or native ABI as cleanup. Consider historical data readability and migration.
- Never write secrets, tokens, private keys, real `.env` contents, private file contents, or cloud credentials into code, documentation, or logs. Use `.env.example` for variable names. Do not regenerate keys/certificates, unseal Vault, seed/reset data, or delete Docker volumes merely to verify a routine change.
- Do not edit native/WASM binaries, third-party headers, or minified assets directly. Vault plugin changes belong in upstream source and its build process; verify output and architecture before replacing distributed binaries.

## Running and verification

These commands are guidance for relevant tasks, not a request to start or initialize the system each session.

| Purpose | Working directory | Command |
| --- | --- | --- |
| Check changes | root | `rtk git diff --check` |
| Install Python dependencies in an isolated environment | root | `rtk python -m pip install -r src/requirements.txt` |
| Django system checks | `src/` | `rtk python manage.py check --settings=config.settings.development` |
| Existing Django tests with a separate test DB | `src/` | `rtk python manage.py test crypto_access --settings=config.settings.development` |
| R01/R02 regressions with isolated DB/keys/storage | `src/` | `rtk python -m django test security_tests --settings=security_tests.settings --noinput` |
| Detect missing model migrations without writing files | `src/` | `rtk python manage.py makemigrations --check --dry-run --settings=config.settings.development` |
| Install frontend dependencies | `src/theme/static_src/` | `rtk npm ci` |
| Build Tailwind | `src/theme/static_src/` | `rtk npm run build` |
| Build/start the development stack | root | `rtk python start.py build`, then `rtk python start.py up` |
| View CLI help | root | `rtk python start.py help` (omit `--ai`/`--vpn` to avoid writing `.env`) |
| Container status with default Compose | root | `rtk docker compose --project-directory . -f docker/docker-compose.yml ps` |

- Django reads the root `.env` even with development settings. Run tests only with isolated DB, credentials, caches, and storage; never use production services for tests.
- Django checks do not prove Vault, ClamAV, native crypto, or cloud storage works. State which checks actually ran and which dependencies were unavailable.
- Do not blindly run the full pytest suite. Read the testing section in `FACTS.md`: scripts in `src/tests/` are not all safe isolated tests.
- For authorization/crypto changes, test both allow and deny cases. For storage, check legacy schemes/files, metadata, and versions when relevant. Keep verification scoped and do not fix unrelated historical issues.
- `start.py initdata` writes data, seeds test users/policies, and initializes Vault; use it only when environment initialization is needed. `start.py clean` can remove containers and volumes containing data/keys.
- `start.py` has no `status` command. Use Compose `ps` with the active files/profiles. Put global flags before the command, e.g. `rtk python start.py --ai up`; argparse captures arguments after the command as forwarded `rest` arguments.
- `up`/`restart` can invoke the Vault manager and write extracted public keys. `--prod` is forwarded to the Vault manager, which does not automatically unseal an initialized Vault after restart. CLI success alone does not establish Vault readiness.
- `--ai` writes `AI_FEATURES_ENABLED=True` to `.env`; `--vpn`/`vpn_client` can write `VPN_PROTO`. Omit these flags for read-only inspection. Omitting `--ai` later does not reset the feature flag to False.
- `start.py update` runs git pull, fetches the selected upstream release (or compiles source when explicitly selected), and builds/restarts the stack. It is not a harmless refresh during editing. `rebuild` runs `down -v` and can lose data/keys; use a separate procedure for a no-cache build that preserves volumes.

## Handoff and documentation

- Write new documentation in English by default outside `docs/`. Under `docs/`, maintain matching English and Vietnamese versions in `docs/en/` and `docs/vi/`. Prefer these directories for detailed guides; keep root/module READMEs concise and link to the guides.
- Report what changed, why, checks performed, and remaining verification gaps. Do not claim a security property is guaranteed solely from a README/comment.
- Update `FACTS.md` when changing architecture, configuration, crypto flows, entrypoints, or test procedures. Important facts must point to source files for future verification.
- `AGENTS.md` contains working instructions; `FACTS.md` contains observed project facts. Do not turn either file into a session log or secret store.
