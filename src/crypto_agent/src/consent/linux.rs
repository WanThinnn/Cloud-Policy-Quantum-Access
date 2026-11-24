use dbus::{
    arg::{RefArg, Variant},
    blocking::Connection,
};
use std::{collections::HashMap, time::Duration};

const DESTINATION: &str = "org.freedesktop.PolicyKit1";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const ACTION: &str = "com.cpqa.crypto-agent.verify-user";
type Details = HashMap<String, String>;
type Subject = (String, HashMap<String, Variant<Box<dyn RefArg>>>);
type Authorization = (bool, bool, Details);
type Action = (
    String,
    String,
    String,
    String,
    String,
    String,
    u32,
    u32,
    u32,
    Details,
);

fn connection() -> Result<Connection, &'static str> {
    Connection::new_system().map_err(|_| "os_verification_unavailable")
}

fn subject(connection: &Connection) -> Subject {
    // The system bus resolves the credentials of this live connection; no PID race.
    let mut properties: HashMap<String, Variant<Box<dyn RefArg>>> = HashMap::new();
    properties.insert(
        "name".into(),
        Variant(Box::new(connection.unique_name().to_string())),
    );
    ("system-bus-name".into(), properties)
}

fn validate_policy(actions: &[Action]) -> Result<(), &'static str> {
    let action = actions
        .iter()
        .find(|action| action.0 == ACTION)
        .ok_or("os_verification_setup_required")?;
    // All session types require the same user, every time (auth_self = 1).
    // Reject auth_self_keep, admin authentication and unconditional authorization.
    if (action.6, action.7, action.8) != (1, 1, 1) {
        return Err("os_verification_policy_invalid");
    }
    Ok(())
}

fn check_policy(connection: &Connection) -> Result<(), &'static str> {
    let proxy = connection.with_proxy(DESTINATION, PATH, Duration::from_secs(5));
    let (actions,): (Vec<Action>,) = proxy
        .method_call(INTERFACE, "EnumerateActions", ("",))
        .map_err(|_| "os_verification_unavailable")?;
    validate_policy(&actions)
}

fn check(
    connection: &Connection,
    interactive: bool,
    cancellation: &str,
) -> Result<Authorization, &'static str> {
    let proxy = connection.with_proxy(
        DESTINATION,
        PATH,
        Duration::from_secs(if interactive { 120 } else { 5 }),
    );
    let response: Result<(Authorization,), dbus::Error> = proxy.method_call(
        INTERFACE,
        "CheckAuthorization",
        (
            subject(connection),
            ACTION,
            Details::new(),
            u32::from(interactive),
            cancellation,
        ),
    );
    match response {
        Ok((authorization,)) => Ok(authorization),
        Err(error) => {
            // Cancel a timed-out challenge so it cannot leave an OS prompt behind.
            if interactive {
                let cancel_proxy = connection.with_proxy(DESTINATION, PATH, Duration::from_secs(2));
                let _: Result<(), dbus::Error> = cancel_proxy.method_call(
                    INTERFACE,
                    "CancelCheckAuthorization",
                    (cancellation,),
                );
            }
            match error.name() {
                Some("org.freedesktop.PolicyKit1.Error.Cancelled") => {
                    Err("os_verification_cancelled")
                }
                Some("org.freedesktop.DBus.Error.NoReply") => Err("os_verification_timeout"),
                _ => Err("os_verification_unavailable"),
            }
        }
    }
}

fn challenge_required(result: &Authorization) -> Result<(), &'static str> {
    if result.0
        || result
            .2
            .contains_key("polkit.retains_authorization_after_challenge")
        || result.2.contains_key("polkit.temporary_authorization_id")
    {
        return Err("os_verification_policy_invalid");
    }
    if !result.1 {
        return Err("os_verification_denied");
    }
    Ok(())
}

fn verified(result: Authorization) -> Result<(), &'static str> {
    if result.2.contains_key("polkit.dismissed") {
        return Err("os_verification_cancelled");
    }
    if result.2.contains_key("polkit.temporary_authorization_id") {
        return Err("os_verification_policy_invalid");
    }
    if result.0 && !result.1 {
        Ok(())
    } else {
        Err("os_verification_denied")
    }
}

pub fn check_availability() -> Result<(), &'static str> {
    let connection = connection()?;
    check_policy(&connection)?;
    challenge_required(&check(&connection, false, "")?)
}

pub fn confirm(_message: &str) -> Result<(), &'static str> {
    let connection = connection()?;
    check_policy(&connection)?;
    challenge_required(&check(&connection, false, "")?)?;
    // The installed action supplies a fixed, trusted prompt. Unprivileged callers
    // must not supply polkit.message details (polkit rejects that override).
    // One challenge on a newly created connection: this ID is unique per caller.
    verified(check(&connection, true, "cpqa-verification")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the installed CPQA action and a running system polkit service"]
    fn installed_polkit_requires_a_fresh_challenge() {
        check_availability().unwrap();
    }

    #[test]
    fn requires_fresh_self_authentication_for_every_session() {
        let mut action: Action = (
            ACTION.into(),
            "".into(),
            "".into(),
            "".into(),
            "".into(),
            "".into(),
            1,
            1,
            1,
            Details::new(),
        );
        assert!(validate_policy(&[action.clone()]).is_ok());
        for value in [0, 2, 3, 4, 5] {
            action.8 = value;
            assert_eq!(
                validate_policy(&[action.clone()]),
                Err("os_verification_policy_invalid")
            );
        }
        assert_eq!(validate_policy(&[]), Err("os_verification_setup_required"));
    }

    #[test]
    fn refuses_silent_or_cached_authorization() {
        assert!(challenge_required(&(false, true, Details::new())).is_ok());
        assert!(challenge_required(&(true, false, Details::new())).is_err());
        assert!(challenge_required(&(false, false, Details::new())).is_err());
        let cached = Details::from([(
            "polkit.retains_authorization_after_challenge".into(),
            "1".into(),
        )]);
        assert!(challenge_required(&(false, true, cached)).is_err());
    }

    #[test]
    fn accepts_only_verified_and_non_retained_results() {
        assert!(verified((true, false, Details::new())).is_ok());
        assert!(verified((false, true, Details::new())).is_err());
        assert!(verified((false, false, Details::new())).is_err());
        assert!(verified((true, true, Details::new())).is_err());
        for key in ["polkit.dismissed", "polkit.temporary_authorization_id"] {
            assert!(verified((true, false, Details::from([(key.into(), "1".into())]))).is_err());
        }
    }
}
