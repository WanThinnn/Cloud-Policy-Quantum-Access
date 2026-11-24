use crate::{consent, store, upstream::Upstream};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const PROTOCOL: &str = "cpqa-crypto/v1";
const INTENT_PROTOCOL: &str = "cpqa-signing-intent/v2";
pub const MAX_MESSAGE: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origin: String,
    extensions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    origin: String,
}

fn valid_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return false;
    }
    port.is_none_or(|value| {
        value
            .parse::<u16>()
            .is_ok_and(|number| number != 0 && number != 443 && number.to_string() == value)
    })
}

fn site_path(config_path: &Path) -> Result<std::path::PathBuf, &'static str> {
    if cfg!(target_os = "macos") {
        let root = dirs::data_local_dir().ok_or("site_not_configured")?;
        Ok(root.join("CPQA").join("Crypto Agent").join("site.json"))
    } else {
        Ok(config_path.with_file_name("site.json"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: String,
    origin: String,
    command: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    GetCapabilities {
        user_id: u64,
        device_id: Option<Uuid>,
    },
    EnrollSigningKey {
        payload: String,
    },
    SignDocument {
        payload: String,
    },
    ImportSigningKey {
        payload: String,
        public_key: String,
        secret_key: Secret,
    },
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    protocol: String,
    origin: String,
    operation: String,
    request_id: Uuid,
    user_id: u64,
    device_id: Uuid,
    expires_at: u64,
    key_id: Option<u64>,
    file_id: Option<u64>,
    version: Option<u64>,
    target: Option<String>,
    sha3_256: Option<String>,
}

fn is_digest(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn validate_intent(
    payload: &str,
    origin: &str,
    operation: &str,
    now: u64,
) -> Result<Intent, &'static str> {
    if !payload.is_ascii() || payload.len() > 4096 {
        return Err("invalid_intent");
    }
    let intent: Intent = serde_json::from_str(payload).map_err(|_| "invalid_intent")?;
    if intent.protocol != INTENT_PROTOCOL
        || intent.origin != origin
        || intent.operation != operation
        || intent.request_id.is_nil()
        || intent.device_id.is_nil()
        || intent.user_id == 0
        || intent.expires_at <= now
        || intent.expires_at - now > 185
    {
        return Err("invalid_intent");
    }
    let valid = if operation == "sign_document" {
        intent.key_id.is_some_and(|id| id > 0)
            && intent.version.is_some_and(|version| version > 0)
            && intent.file_id != Some(0)
            && is_digest(intent.target.as_deref())
            && is_digest(intent.sha3_256.as_deref())
    } else {
        (if operation == "import_signing_key" {
            intent.key_id.is_some_and(|id| id > 0)
        } else {
            intent.key_id != Some(0)
        }) && intent.file_id.is_none()
            && intent.version.is_none()
            && intent.target.is_none()
            && intent.sha3_256.is_none()
    };
    valid.then_some(intent).ok_or("invalid_intent")
}

fn unix_time() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| "invalid_clock")
}

fn confirm_intent(intent: &Intent, message: &str) -> Result<(), &'static str> {
    consent::confirm(message)?;
    if unix_time()? >= intent.expires_at {
        return Err("signing_intent_expired");
    }
    Ok(())
}

fn import_proof(
    lib: &Upstream,
    payload: &str,
    public_key: &str,
    secret: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let public = STANDARD
        .decode(public_key)
        .map_err(|_| "invalid_signing_key")?;
    let message = format!("{payload}\n{public_key}");
    let proof = lib.sign(message.as_bytes(), secret)?;
    if !lib.verifies(message.as_bytes(), &proof, &public) {
        return Err("invalid_signing_key");
    }
    Ok(proof)
}

fn handle(
    config: &Config,
    request: Request,
    load_upstream: impl FnOnce() -> Result<&'static Upstream, &'static str>,
) -> Result<Value, &'static str> {
    if request.protocol != PROTOCOL || config.origin != request.origin {
        return Err("unsupported_protocol_or_origin");
    }
    let origin = &config.origin;
    let lib = load_upstream()?;
    let now = unix_time()?;
    match request.command {
        Operation::GetCapabilities { user_id, device_id } => {
            let has_key = if let Some(device_id) = device_id {
                store::SigningKey::new(origin, user_id, device_id)?.exists()?
            } else {
                false
            };
            Ok(json!({
                "protocol": PROTOCOL,
                "version": env!("CARGO_PKG_VERSION"),
                "operations": ["get_capabilities", "enroll_signing_key", "sign_document", "import_signing_key"],
                "has_key": has_key,
                "user_verification": "per_operation",
                "verification_error": consent::check_availability().err()
            }))
        }
        Operation::EnrollSigningKey { payload } => {
            let intent = validate_intent(&payload, origin, "enroll_signing_key", now)?;
            confirm_intent(
                &intent,
                "CPQA wants to register this device for document signing.",
            )?;
            let location = store::SigningKey::new(origin, intent.user_id, intent.device_id)?;
            let (public, secret) = lib.generate_keypair()?;
            let public = STANDARD.encode(public);
            let proof = lib.sign(format!("{payload}\n{public}").as_bytes(), &secret)?;
            location.save(&secret)?;
            Ok(json!({"public_key": public, "signature": STANDARD.encode(proof)}))
        }
        Operation::SignDocument { payload } => {
            let intent = validate_intent(&payload, origin, "sign_document", now)?;
            confirm_intent(
                &intent,
                "CPQA wants to sign the selected document for upload.",
            )?;
            let location = store::SigningKey::new(origin, intent.user_id, intent.device_id)?;
            let signature = lib.sign(payload.as_bytes(), &location.open()?)?;
            Ok(json!({"signature": STANDARD.encode(signature)}))
        }
        Operation::ImportSigningKey {
            payload,
            public_key,
            secret_key,
        } => {
            let intent = validate_intent(&payload, origin, "import_signing_key", now)?;
            confirm_intent(
                &intent,
                "CPQA wants to move your existing document signing key to this device.",
            )?;
            let secret = Zeroizing::new(
                STANDARD
                    .decode(&secret_key.0)
                    .map_err(|_| "invalid_signing_key")?,
            );
            let proof = import_proof(lib, &payload, &public_key, &secret)?;
            store::SigningKey::new(origin, intent.user_id, intent.device_id)?.save(&secret)?;
            Ok(json!({"public_key": public_key, "signature": STANDARD.encode(proof)}))
        }
    }
}

impl Config {
    fn read(path: &Path) -> Result<Self, &'static str> {
        Self::read_with_site(path, || site_path(path))
    }

    fn read_with_site(
        path: &Path,
        site_path: impl FnOnce() -> Result<std::path::PathBuf, &'static str>,
    ) -> Result<Self, &'static str> {
        let config = fs::read(path).map_err(|_| "invalid_installation")?;
        let mut config: Self =
            serde_json::from_slice(&config).map_err(|_| "invalid_installation")?;
        if config.origin.is_empty() {
            let site = fs::read(site_path()?).map_err(|_| "site_not_configured")?;
            let site: Site = serde_json::from_slice(&site).map_err(|_| "site_not_configured")?;
            config.origin = site.origin;
        }
        if !valid_origin(&config.origin) {
            return Err("site_not_configured");
        }
        Ok(config)
    }
}

pub fn handle_chromium(
    executable: &Path,
    caller: &str,
    read_message: impl FnOnce() -> Result<Vec<u8>, &'static str>,
) -> Result<Value, &'static str> {
    #[cfg(target_os = "macos")]
    let config_path =
        mac_app_contents(executable).map(|contents| contents.join("Resources/crypto-agent.json"));
    #[cfg(not(target_os = "macos"))]
    let config_path = None;
    let config = Config::read(
        &config_path.unwrap_or_else(|| executable.with_file_name("crypto-agent.json")),
    )?;
    if !config
        .extensions
        .iter()
        .any(|extension| extension == caller)
    {
        return Err("unauthorized_extension");
    }
    let frame = Zeroizing::new(read_message()?);
    dispatch(&config, &frame, Upstream::load)
}

#[cfg(target_os = "macos")]
pub(crate) fn mac_app_contents(executable: &Path) -> Option<&Path> {
    let helpers = executable.parent()?;
    if helpers.file_name()? != "Helpers" {
        return None;
    }
    helpers.parent().filter(|path| path.ends_with("Contents"))
}

fn dispatch(
    config: &Config,
    frame: &[u8],
    load_upstream: impl FnOnce() -> Result<&'static Upstream, &'static str>,
) -> Result<Value, &'static str> {
    if frame.is_empty() || frame.len() > MAX_MESSAGE {
        return Err("invalid_frame");
    }
    let request = serde_json::from_slice(frame).map_err(|_| "invalid_request")?;
    handle(config, request, load_upstream)
}

pub fn response(result: Result<Value, &'static str>) -> Value {
    match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(code) => json!({"ok": false, "code": code}),
    }
}

#[cfg(target_os = "macos")]
mod safari;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a deployed upstream shared library"]
    fn imported_key_preserves_upstream_signatures() {
        let path =
            std::env::var("CPQA_TEST_UPSTREAM_LIB").expect("set an absolute shared library path");
        let lib = Upstream::load_at(Path::new(&path)).unwrap();
        let (public, secret) = lib.generate_keypair().unwrap();
        let previous = lib.sign(b"historical document", &secret).unwrap();
        let proof =
            import_proof(&lib, "transfer-intent", &STANDARD.encode(&public), &secret).unwrap();
        assert!(lib.verifies(b"historical document", &previous, &public));
        assert!(lib.verifies(
            format!("transfer-intent\n{}", STANDARD.encode(&public)).as_bytes(),
            &proof,
            &public
        ));
        let (other, _) = lib.generate_keypair().unwrap();
        assert!(import_proof(&lib, "transfer-intent", &STANDARD.encode(other), &secret).is_err());
    }

    #[test]
    fn site_binding_requires_a_canonical_https_origin() {
        for good in [
            "https://cloudsafe.cyberfortress.local",
            "https://files.company.example:8443",
            "https://localhost",
        ] {
            assert!(valid_origin(good));
        }
        for bad in [
            "",
            "http://cpqa.example",
            "https://cpqa.example/",
            "https://cpqa.example:443",
            "https://cpqa.example:08443",
            "https://cpqa.example:65536",
            "https://a@cpqa.example",
            "https://cpqa.example/path",
            "https://CPQA.example",
            "https://.example",
            "https://a..example",
        ] {
            assert!(!valid_origin(bad), "{bad}");
        }
    }

    #[test]
    fn universal_binary_uses_only_installed_site_binding() {
        use aes_gcm::aead::rand_core::RngCore;
        let mut random = [0u8; 16];
        aes_gcm::aead::OsRng.fill_bytes(&mut random);
        let root = std::env::temp_dir().join(format!("cpqa-site-{}", Uuid::from_bytes(random)));
        fs::create_dir(&root).unwrap();
        let bootstrap = root.join("crypto-agent.json");
        let site = root.join("site.json");
        fs::write(&bootstrap, br#"{"origin":"","extensions":["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]}"#).unwrap();
        assert!(Config::read_with_site(&bootstrap, || Ok(site.clone())).is_err());
        fs::write(&site, br#"{"origin":"https://tenant.example"}"#).unwrap();
        let config = Config::read_with_site(&bootstrap, || Ok(site.clone())).unwrap();
        assert_eq!(config.origin, "https://tenant.example");
        let frame = serde_json::to_vec(
            &json!({"protocol": PROTOCOL, "origin": "https://other.example",
            "command": {"operation": "get_capabilities", "user_id": 1, "device_id": null}}),
        )
        .unwrap();
        assert_eq!(
            dispatch(&config, &frame, || panic!(
                "foreign sites must not load crypto"
            )),
            Err("unsupported_protocol_or_origin")
        );
        fs::write(&site, br#"{"origin":"http://tenant.example"}"#).unwrap();
        assert!(Config::read_with_site(&bootstrap, || Ok(site.clone())).is_err());
        fs::remove_file(site).unwrap();
        fs::remove_file(bootstrap).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn rejects_an_invalid_request_before_loading_the_upstream() {
        let origin = "https://cpqa.example";
        let config = Config {
            origin: origin.to_owned(),
            extensions: Vec::new(),
        };
        let command = json!({"operation": "get_capabilities", "user_id": 1, "device_id": null});
        let request = |origin: &str, command: Value| {
            serde_json::to_vec(&json!({"protocol": PROTOCOL, "origin": origin, "command": command}))
                .unwrap()
        };
        let reject_load = || panic!("rejected requests must not load the native library");
        assert_eq!(
            dispatch(
                &config,
                &request("https://foreign.example", command.clone()),
                reject_load
            ),
            Err("unsupported_protocol_or_origin")
        );
        assert_eq!(
            dispatch(
                &config,
                &request(origin, json!({"operation": "sign_bytes", "payload": "abc"})),
                reject_load
            ),
            Err("invalid_request")
        );
        let mut extra = command;
        extra["unexpected"] = json!(true);
        assert_eq!(
            dispatch(&config, &request(origin, extra), reject_load),
            Err("invalid_request")
        );
    }
}
