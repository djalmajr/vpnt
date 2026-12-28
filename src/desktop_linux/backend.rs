use crate::{
    app::App,
    bridge::{Reply, Request},
    broker::Broker,
    desktop_actor::Actor,
    preferences::host::{Error, Unavailable},
    secret_service::LinuxSecretService,
};
use std::time::Instant;

#[doc(hidden)]
pub struct Backend(Actor);

impl Backend {
    pub fn new(demo: bool, reply: impl Fn(Reply) + Send + 'static) -> std::io::Result<Self> {
        Actor::spawn_with_updates(
            move || {
                if demo {
                    (Some(App::demo()), None)
                } else {
                    (None, Some(real_broker()))
                }
            },
            super::preferences::updates,
            reply,
        )
        .map(Self)
    }

    #[allow(
        clippy::result_unit_err,
        reason = "preserve the desktop backend interface"
    )]
    pub fn send(&self, request: Request, received: Instant) -> Result<(), ()> {
        self.0.send(request, received)
    }
}

/// The record only reaches the broker of the installed app.
fn arriving_broker<S: crate::secrets::SecretStore>(
    broker: Broker<S>,
    installed: bool,
    swap: Option<crate::update::Swap>,
) -> Broker<S> {
    broker.arriving(if installed { swap } else { None })
}

fn real_broker() -> Broker<LinuxSecretService> {
    let installed = super::preferences::is_installed_app();
    let swap = installed.then(crate::update::take_swap).flatten();
    let broker = arriving_broker(Broker::runtime(LinuxSecretService::new()), installed, swap);
    match super::preferences::current() {
        Ok(host) => broker.with_preferences_host(host),
        Err(Error::Storage) => {
            broker.with_preferences_host(Box::new(Unavailable::new(Error::Storage)))
        }
        Err(_) => broker,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::parse_request;
    use std::{sync::mpsc, time::Duration};

    struct NoSecrets;
    impl crate::secrets::SecretStore for NoSecrets {
        fn contains(
            &self,
            _: &str,
            _: crate::model::VpnKind,
        ) -> Result<bool, crate::secrets::SecretError> {
            Ok(true)
        }
        fn load(
            &self,
            _: &str,
            _: crate::model::VpnKind,
        ) -> Result<crate::secrets::Credentials, crate::secrets::SecretError> {
            Err(crate::secrets::SecretError::Unavailable)
        }
        fn save(
            &self,
            _: &str,
            _: crate::model::VpnKind,
            _: &crate::secrets::Credentials,
        ) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
        fn remove(
            &self,
            _: &str,
            _: crate::model::VpnKind,
        ) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
    }

    #[test]
    fn only_the_installed_app_arrives_with_the_record() {
        let swap = crate::update::Swap {
            from: crate::update::Version::parse("0.5.0").unwrap(),
            to: crate::update::Version::current(),
            process: 1,
            at: 1,
            again: vec!["office".into()],
            component: false,
        };
        // It never calls the helper: there may be a real one on this computer.
        let broker = || Broker::runtime_when(NoSecrets, Some(Box::new(|| false)));
        let installed = arriving_broker(broker(), true, Some(swap.clone()));
        assert!(installed.is_arriving("office"));
        let elsewhere = arriving_broker(broker(), false, Some(swap));
        assert!(!elsewhere.is_arriving("office"));
    }

    #[test]
    fn backend_intercepts_ovpn_metadata_before_demo_dispatch() {
        let (send, receive) = mpsc::channel();
        let backend = Backend::new(true, move |reply| {
            let _ = send.send(reply);
        })
        .unwrap();
        let request = parse_request(&serde_json::json!({
            "id":"inspection",
            "command":{"type":"inspect_ovpn","content":"remote fixture.example.test 1194\n<ca>\nSYNTHETIC\n</ca>\n"}
        }).to_string()).unwrap();
        backend.send(request, Instant::now()).unwrap();
        let reply = receive.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(reply.id, "inspection");
        assert_eq!(reply.ovpn.unwrap().gateway, "fixture.example.test");
    }
}
