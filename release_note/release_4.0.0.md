## Cloud Policy **Quantum** Access v4.0.0

Version 4.0.0 adds CoverCrypt, native signing agents, runtime administration and
stronger session and file-version controls to the v3.0.0 baseline.

### What's New in v4.0.0

**Cloud Policy Quantum Access now supports Post-Quantum Ciphertext-Policy Attribute-based Encryption (ABE) through the [CoverCrypt scheme](https://eprint.iacr.org/2023/836), with both post-quantum-only and hybrid encryption modes.**

## CoverCrypt research papers

The [2025 CoverCrypt security analysis](https://eprint.iacr.org/2025/544)
connects the hybrid construction to ETSI TS 104 015. The original 2023 paper
provides its earlier research foundation. Both references below link to their
IACR publication records.

| Paper | What it contributes | Connection to this SDK |
| --- | --- | --- |
| Theophile Brezot, Paola de Perthuis and David Pointcheval, [Covercrypt: an Efficient Early-Abort KEM for Hidden Access Policies with Traceability from the DDH and LWE](https://eprint.iacr.org/2023/836), ESORICS 2023 | A subset-cover-based construction for access-policy key encapsulation, combining classical and post-quantum assumptions, hidden target sets and tracing capabilities. | The research basis cited by the vendored implementation and by ETSI TS 104 015. |
| Theophile Brezot, Chloe Hebant, Paola de Perthuis and David Pointcheval, [Security Analysis of Covercrypt: A Quantum-Safe Hybrid Key Encapsulation Mechanism for Hidden Access Policies](https://eprint.iacr.org/2025/544), 2025 preprint | Formal analysis of a generic construction applied to CoverCrypt with ECDH and ML-KEM, addressing chosen-ciphertext security, anonymity and traceability in the ETSI TS 104 015 context. | Additional security-analysis literature for the modern hybrid construction. Its publication record identifies it as a preprint, distinct from the original 2023 construction. |

#### 1. CoverCrypt Integration & Attribute Management
- **Three ABE schemes:** CoverCrypt joins AC17 and TKN20, with scheme-aware encryption and historical-file routing. CoverCrypt supports post-quantum and hybridized modes through the upstream library.
- **Database-driven dimensions:** Active attribute definitions and user types generate the CoverCrypt catalog. User keys accept partial attribute sets; actual policies still determine access.
- **Explicit synchronization:** Finish editing attributes and values, then click **Update CoverCrypt attributes**. Saved changes remain visible with a warning until synchronized. Other schemes skip this step.
- **Resumable growth:** Background jobs, verified authority responses and Vault KV CAS support retry and historical reads. Multiple new values use the upstream batch API when available, reducing repeated native updates and authority reads.

#### 2. CPQA Crypto Agent & Signing-Key Management (Experimental)
- **Native signing:** Optional agents support Windows x64, Linux x64, macOS Intel and Apple silicon, with Chromium Native Messaging and a Safari bridge.
- **Platform authentication:** Registration and signing use Windows Hello, macOS LocalAuthentication or Linux polkit, with OS credential storage and origin-bound requests.
- **Simpler setup and recovery:** Security Keys distributes verified installers and supports choosing or replacing a signing passkey. Recovery phrases can unlock or rebind an existing key; new recovery blobs use Argon2id and retain legacy compatibility.
- **One active signing key:** Switching signing methods preserves historical public-key records. Supported imports retain the same key identity and recovery data.

#### 3. Runtime Administration & Access Controls
- **System Settings:** Active super administrators can update validated runtime settings with CSRF, revisions and audit records. SMTP secrets use write-only Vault references.
- **Strict document policies:** `SUPER_ADMIN_REQUIRE_POLICY` controls whether administrators must satisfy document policies. Application permission checks and cryptographic decryption remain separate.
- **Session-bound JWTs:** Refresh rotation retains the session identity and rejects replay, revoked sessions and inactive accounts. Bearer and cookie authentication share session validation.
- **File-version controls:** Encrypted versions retain scheme, signature and authority metadata. Compatible historical versions can be verified, scanned and restored as a new version.

#### 4. Deployment & CI/CD
- **Matched release artifacts:** Docker defaults to a SHA-256-verified upstream package containing both the Vault plugin and native library. Source builds remain explicit; CPQA does not patch upstream crypto code.
- **Vault runtime identity:** Production configuration supports a separate, finite-lived application token and optional internal decryption without exporting intermediate user keys to Django.
- **Safer updates:** `start.py update` builds before restarting and preserves existing volumes. Dual-stack Gunicorn/Nginx connectivity retains IPv6 support.
- **Release checks:** Application, browser and deployment regressions gate Docker publication. Tags must match `VERSION` and a non-empty release note; real Vault/Raft contract tests precede image publication. Agent installers retain their separate platform workflow.
- **Manual verification builds:** Every workflow supports manual runs that upload artifacts or check logs. Manual runs do not push Docker images or create GitHub Releases; publication requires a matching release-tag push.

---

### Upgrade Notes
- Back up the database and Vault storage, then apply migrations through `0035_covercryptcatalogjob`. Existing keys and ciphertexts must be retained.
- Initialize or reconcile a CoverCrypt authority before using it for uploads. Additive catalog updates do not replace setup or grant new rights to old user keys.
- Batch value growth requires matched upstream **6.2.1-beta or newer artifacts**. With 6.2.0, CPQA uses the existing single-value API. Application and upstream library versions are independent.
- Native signing is opt-in through `NATIVE_SIGNING_ENABLED`; install the agent and required platform services before enabling it for users.


### Quick Start
```bash
git clone https://github.com/WanThinnn/Cloud-Policy-Quantum-Access.git
cd Cloud-Policy-Quantum-Access
python start.py --prod build
python start.py --prod up
python start.py --prod initdata
```

If you are running the application locally from the source code without pulling the pre-built Docker images, you can omit the `--prod` flag:

```bash
git clone https://github.com/WanThinnn/Cloud-Policy-Quantum-Access.git
cd Cloud-Policy-Quantum-Access
python start.py build
python start.py up
python start.py initdata
```
Use `--prod` before the command for the production Compose configuration.
Existing deployments should follow the [upgrade and crypto lifecycle guide](../docs/en/covercrypt-configuration-lifecycle.md).
