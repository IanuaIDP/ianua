//! Where the demo company's apps and model are, for `ianua demo` alone.
//!
//! By default the demo points at addresses under `example.com`, which
//! nothing answers, so a seeded deployment shows its routes, tools and
//! provider without any of them working. Pointed at a running backend and
//! a model server, the same seed makes a demo whose apps answer through
//! the gateway and whose agents think and act.

use ianua_boot::env::{ConfigError, Env, Read};
use ianua_domain::domains::agents::execution::model_provider::{ModelEndpoint, ModelName};
use ianua_domain::types::{HttpUrl, OtpauthUrl};

use crate::command::Command;

/// The backend every demo service forwards to.
const UPSTREAM: &str = "DEMO_UPSTREAM_URL";

/// The model server the demo's model provider points at.
const MODEL_ENDPOINT: &str = "DEMO_MODEL_ENDPOINT";

/// The model the demo's agents ask for.
const MODEL: &str = "DEMO_MODEL";

/// The owner's authenticator link, which a later run signs them in with.
const OWNER_AUTHENTICATOR: &str = "DEMO_OWNER_AUTHENTICATOR";

/// Where the demo's apps and model are when nothing says: addresses no
/// request can reach.
const DEFAULT_UPSTREAM: &str = "https://halcyon.example.com";
const DEFAULT_MODEL_ENDPOINT: &str = "https://models.example.com/v1";
const DEFAULT_MODEL: &str = "qwen2.5:14b";

/// Where the demo's apps and model are.
#[derive(Debug, Clone)]
pub struct DemoConfig {
    /// `DEMO_UPSTREAM_URL`: the backend behind every demo route.
    pub upstream: HttpUrl,
    /// `DEMO_MODEL_ENDPOINT`: an OpenAI-compatible model server, such as
    /// Ollama's `http://127.0.0.1:11434/v1`.
    pub model_endpoint: ModelEndpoint,
    /// `DEMO_MODEL`: the model asked for there.
    pub model: ModelName,
    /// `DEMO_OWNER_AUTHENTICATOR`: the authenticator link the first run
    /// set up for the owner and printed once. A later run that has
    /// something to make signs the owner in with the code it shows; without
    /// it, such a run is refused. Never printed.
    pub owner_authenticator: Option<OtpauthUrl>,
}

impl DemoConfig {
    /// The demo's addresses for `command`, read from `vars`, or `None` for
    /// any command other than `demo`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Rejected`] naming the setting whose value does not
    /// read.
    pub fn read(vars: &Env, command: &Command) -> Read<Option<Self>> {
        if *command != Command::Demo {
            return Ok(None);
        }
        Ok(Some(Self {
            upstream: read_or(vars, UPSTREAM, DEFAULT_UPSTREAM, HttpUrl::new)?,
            model_endpoint: read_or(
                vars,
                MODEL_ENDPOINT,
                DEFAULT_MODEL_ENDPOINT,
                ModelEndpoint::new,
            )?,
            model: read_or(vars, MODEL, DEFAULT_MODEL, ModelName::new)?,
            owner_authenticator: vars
                .secret(OWNER_AUTHENTICATOR)?
                .map(|link| OtpauthUrl::new(link.expose().to_owned()))
                .transpose()
                .map_err(|cause| ConfigError::rejected(OWNER_AUTHENTICATOR, cause))?,
        }))
    }
}

/// `name` read by `parse`, or `default` read by it when `name` is unset.
fn read_or<T, E>(
    vars: &Env,
    name: &str,
    default: &str,
    parse: impl FnOnce(String) -> Result<T, E>,
) -> Read<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    parse(vars.text(name, default)?).map_err(|cause| ConfigError::rejected(name, cause))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With nothing set, the demo points at addresses nobody answers.
    #[test]
    fn the_demo_points_nowhere_unless_told() {
        let read = DemoConfig::read(&Env::of([]), &Command::Demo)
            .unwrap()
            .unwrap();

        assert_eq!(read.upstream.as_str(), DEFAULT_UPSTREAM);
        assert_eq!(read.model_endpoint.as_str(), DEFAULT_MODEL_ENDPOINT);
        assert_eq!(read.model.as_str(), DEFAULT_MODEL);
    }

    /// A running backend and a local model server are taken as given.
    #[test]
    fn the_demo_takes_a_local_backend_and_model() {
        let vars = Env::of([
            (UPSTREAM, "http://127.0.0.1:57100"),
            (MODEL_ENDPOINT, "http://127.0.0.1:11434/v1"),
            (MODEL, "qwen2.5:7b"),
        ]);

        let read = DemoConfig::read(&vars, &Command::Demo).unwrap().unwrap();

        assert_eq!(read.upstream.as_str(), "http://127.0.0.1:57100");
        assert_eq!(read.model_endpoint.as_str(), "http://127.0.0.1:11434/v1");
        assert_eq!(read.model.as_str(), "qwen2.5:7b");
    }

    /// A backend address that is not one is refused, naming the setting.
    #[test]
    fn a_backend_that_is_no_address_is_refused() {
        let vars = Env::of([(UPSTREAM, "not an address")]);

        let refused = DemoConfig::read(&vars, &Command::Demo).unwrap_err();

        assert!(refused.to_string().contains(UPSTREAM), "{refused}");
    }

    /// The owner's authenticator link is read, and refused when it is not
    /// one.
    #[test]
    fn the_owner_authenticator_is_read_and_checked() {
        let link = "otpauth://totp/Halcyon:olivia?secret=JBSWY3DPEHPK3PXP";
        let read = DemoConfig::read(&Env::of([(OWNER_AUTHENTICATOR, link)]), &Command::Demo)
            .unwrap()
            .unwrap();
        let refused = DemoConfig::read(
            &Env::of([(OWNER_AUTHENTICATOR, "https://example.com")]),
            &Command::Demo,
        )
        .unwrap_err();

        assert_eq!(read.owner_authenticator.unwrap().as_str(), link);
        assert!(
            refused.to_string().contains(OWNER_AUTHENTICATOR),
            "{refused}"
        );
    }

    /// Other commands read none of it.
    #[test]
    fn other_commands_read_no_demo_settings() {
        let vars = Env::of([(UPSTREAM, "http://127.0.0.1:57100")]);

        assert!(DemoConfig::read(&vars, &Command::Serve).unwrap().is_none());
    }
}
