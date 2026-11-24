# Crypto Agent platform authentication

Agent 0.4.0 keeps one Rust protocol, ML-DSA implementation and encrypted key
format, with an OS authentication adapter selected at compile time.

GitHub CI publishes universal packages; setup binds the binary to the deployment
origin without rebuilding. See [server downloads and key transfer](crypto-agent-setup.md).

| Platform | Verification for enrollment and every signature | Wrapping-key storage |
| --- | --- | --- |
| Windows | Windows Hello `UserConsentVerifier` | Windows Credential Manager |
| macOS 13+ (Intel/Apple silicon) | `LAContext`, `deviceOwnerAuthentication` | macOS Keychain |
| Linux x86-64 | polkit `auth_self`, without retained authorization | Secret Service |

The agent verifies the intent before asking the OS to authenticate. It checks
expiry again after authentication, then generates or opens the signing key.
Cancellation, rejection, unavailable services and timeout stop key use. macOS
creates a new context for each operation, disables Touch ID reuse, cancels at
120 seconds and invalidates the context. Linux uses the live system-bus
connection as its polkit subject, checks that the installed action requires
`auth_self`, rejects silent/cached authorization, and cancels timed-out checks.
It never asks the application to collect the user's login password.

The existing AES-GCM device-key envelope and signing intent v2 remain unchanged.
The ML-DSA private key is decrypted in agent memory for signing; the OS stores
its AES wrapping key. Signing keys are separate from future E2EE device keys.

## Linux installation

Ubuntu Desktop supplies the authentication agent and keyring in its graphical
session. For a minimal Ubuntu installation, the administrator installs:

```sh
sudo apt-get install polkitd policykit-1-gnome gnome-keyring
```

Run the desktop authentication agent in the user's graphical session and unlock
the user's keyring. From the extracted ZIP, install the fixed CPQA action once:

```sh
sudo bash ./install-linux-policy.sh
bash ./setup.sh
```

Only the policy installation needs root. Browser, agent and setup run as the
normal user. The policy goes in
`/usr/share/polkit-1/actions/com.cpqa.crypto-agent.policy`; it grants no root
command execution. It requires self-authentication for all session types.
Do not replace it with `yes`, `auth_admin` or an authorization-retaining rule.
`os_verification_setup_required` means the action is missing;
`os_verification_policy_invalid` means its authentication requirements changed.

WSL2 runs Linux compilation, native-library, keyring and polkit tests. A Windows
browser uses the Windows agent; a Linux browser in WSLg uses the Linux agent.
The Linux graphical session must have its own authentication agent and keyring.

## macOS build and installation

Build on macOS with Xcode command-line tools and Rust 1.89+. `build.rs` compiles
the small Objective-C adapter and links Foundation, LocalAuthentication and
libobjc. Both the Chromium helper and Safari bridge use the same adapter.
`package_agent.py` includes the authentication usage description in the app and
extension plists before signing. LocalAuthentication selects Touch ID, Apple
Watch or the account password according to the Mac's configuration.

Use [the setup guide](crypto-agent-setup.md) to install the bundle and enable
the browser extension. The existing ad hoc Safari package is for local testing;
organization distribution uses the organization's signing process.

## Automated checks

From the repository root, on the target OS:

```sh
cargo test --locked --manifest-path src/crypto_agent/Cargo.toml --all-targets
python src/crypto_agent/test_os_keyring.py
```

The credential test uses synthetic keys. Linux gets a temporary HOME, private
D-Bus session and GNOME Keyring. macOS gets a disposable keychain and restores
the previous default/search list afterward. Windows creates and removes only
randomly named test credentials. Run Windows credential tests in a normal user
context with access to Credential Manager.

Linux additionally checks the installed action against real polkit:

```sh
cargo test --locked --manifest-path src/crypto_agent/Cargo.toml --lib installed_polkit_requires_a_fresh_challenge -- --ignored
```

After building a platform ZIP, run:

```sh
python src/crypto_agent/src/test/test_packaged_agent.py <artifact-directory> <platform-target>
```

`crypto-agent-checks.yml` runs on Windows, Linux, Mac Intel and Mac Apple
silicon. It builds/tests the OS adapters and actual credential storage, links
the Safari bridge on Mac, and tests browser message authorization. The manual
installer workflow also runs those platform tests before packaging and then
tests real upstream ML-DSA and the packaged Native Messaging entry point.

For interactive acceptance, use **Security Keys → Check Crypto Agent → Register
signing device**, then upload a signed file. Accept one OS prompt, cancel the
next, and repeat the operation to confirm a new prompt appears. The cancelled
operation must not register a device or submit a signature. Keep Chrome/Edge
in front when using Windows Hello.

## Official API references

- [Apple: deviceOwnerAuthentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthentication)
- [Apple: LAContext](https://developer.apple.com/documentation/localauthentication/lacontext)
- [Apple: authentication reuse duration](https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration)
- [polkit: authority D-Bus API](https://www.freedesktop.org/software/polkit/docs/latest/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)
- [polkit: authentication policy and agents](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html)
