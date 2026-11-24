# Set up Crypto Agent

## Enable downloads on a CPQA server

Set `NATIVE_SIGNING_ENABLED=true` in the deployment `.env`. The origin comes
from `CRYPTO_AGENT_ORIGIN`, or `WEBAUTHN_ORIGIN` when that override is empty.
The test default is `https://cloudsafe.cyberfortress.local`. Keep the origin
canonical: HTTPS, no path or trailing slash, and omit the default port 443.

The server uses the pinned GitHub release without a local Rust build:

```dotenv
NATIVE_SIGNING_ENABLED=true
NATIVE_SIGNING_REQUIRED=false
CRYPTO_AGENT_GITHUB_REPOSITORY=WanThinnn/Cloud-Policy-Quantum-Access
CRYPTO_AGENT_RELEASE_TAG=crypto-agent-v0.4.0
CRYPTO_AGENT_ORIGIN=
```

Apply Django migrations and reload the web workers after updating the server.
The first release must have been published by the repository's CI workflow.
Security Keys reads its verified catalog and downloads the prebuilt installer.
The server checks the GitHub asset digest, catalog digest, installer SHA-256
and size before returning a package. Metadata is cached for an hour; failed
lookups retry after a minute. No GitHub credential is needed for public releases.

A local `manifest.json` under `CRYPTO_AGENT_PACKAGE_DIR` takes precedence for
offline/operator-managed distribution. Remove that override intentionally when
switching to GitHub; CPQA does not silently replace an operator's local catalog.

## Install on a device

1. Sign in and open **Security Keys**. The compact agent bar suggests the OS;
   select another platform if needed, then choose **Download**.
2. Extract the complete ZIP. Expand **Setup & version** and run the command
   shown for your deployment. The same GitHub binary serves different domains;
   setup writes the exact site origin into a local configuration file.
3. On Linux first run `sudo bash ./install-linux-policy.sh` once. Run normal
   setup and the browser as the user, without sudo.
4. Enable the browser extension, return to CPQA and select **Check agent**.

Example commands for a company's domain:

```powershell
powershell -NoProfile -File .\setup.ps1 -Origin https://files.company.example
```

```sh
bash ./setup.sh --origin https://files.company.example
```

Windows/Linux store the site binding beside the installed native runtime.
macOS stores it in `~/Library/Application Support/CPQA/Crypto Agent/site.json`,
outside the signed app bundle. A universal extension forwards HTTPS requests
using the caller origin supplied by the browser. The native agent rejects an
origin that differs from this installation binding before loading crypto or
requesting OS verification. A web page cannot supply a different caller origin.

### Browser extension

In Chrome/Edge/Brave/Chromium, open Extensions, enable **Developer mode**, choose
**Load unpacked**, and select the installed `extension` folder printed by setup.
Use that installed folder, not the extracted ZIP folder. Managed browsers need
the organization's extension and Native Messaging policy.

On Safari, setup installs the app into `~/Applications` and opens it once.
In Safari's developer settings enable unsigned extensions, then enable CPQA
and grant access to your CPQA site. The bundled ad hoc app is for local testing;
organization distribution uses its release-signing process.

## One active signing key

The account's active key determines the signing method across browser profiles.
An existing agent key cannot trigger creation of a second passkey signing key.
Sign-in passkeys remain separate from the document signing key.

For a browser signing key, **Switch to Crypto Agent** offers:

- **Create a new key in agent (recommended):** the agent generates a fresh
  key. Only after successful proof/certificate issuance does the transaction
  retire the previous key and activate the new one. Public history remains.
- **Keep my existing key:** unlock with passkey/recovery, then send the same
  private key directly to Native Messaging. The agent verifies the key pair,
  obtains OS verification and saves the encrypted key. The backend receives
  public proof only and keeps the original key ID, certificate and encrypted
  recovery blobs. The browser clears its controlled signing buffers afterward.

New native keys keep private material outside the browser. The keep-key option
retains the existing key's history of browser use. Neither option deletes the
public records needed to verify old signatures. Retired/revoked keys cannot
sign new uploads through CPQA. Migration `0034` keeps the oldest active key
when cleaning up existing duplicates and retires the other public records.

Every enrollment, transfer and signature requires OS verification: Windows
Hello, macOS LocalAuthentication, or Linux polkit. Linux needs a desktop
authentication agent and an unlocked Secret Service keyring. See
[platform authentication](crypto-agent-platform-authentication.md).

## Build and publish once in GitHub

The **Build and release Crypto Agent** workflow builds Windows x64, Linux x64,
Mac Intel and Mac Apple silicon, runs platform/package tests, and publishes
all four ZIPs with `crypto-agent-manifest.json` and `SHA256SUMS`.

Push a tag matching the agent `Cargo.toml` version (`crypto-agent-v0.4.0`), or
run the workflow manually with `publish=true`. `upstream_tag` optionally pins
the upstream SDK; otherwise CI resolves one release once for all runners.
Domain input is unnecessary. A release is published only after every platform
succeeds; existing releases are not overwritten. `--latest=false` keeps the
agent release separate from the application release channel.

Developers can still [build from upstream source](crypto-agent-upstream.md).
