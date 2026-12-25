//! The second factors a tenant offers its people. A new tenant offers
//! none; Halcyon's first tenant lets its people set up an authenticator
//! app, which its approvers need: a money movement an agent asks for is let
//! through only on two people's fresh codes.

use ianua_app::use_case::Command as _;
use ianua_app::use_cases::tenant::settings::UpdateAuthConfigRequest;
use ianua_domain::domains::authentication::methods::MfaPolicy;
use ianua_domain::domains::authentication::mfa::enrolled_factor::MfaMethod;
use ianua_domain::domains::tenant::access::auth_config::{TenantAuthConfig, TenantAuthSettings};

use crate::demo::DemoError;
use crate::demo::seeder::{DemoTenant, Seed, Seeder};

/// `tenant` offering authenticator apps to whoever wants one, unless it
/// does already. The owner proves it is them first, as the change asks.
///
/// # Errors
///
/// [`DemoError`] when the tenant cannot be read, the owner cannot prove it
/// is them, or the change is refused.
pub(super) async fn authenticators(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
) -> Result<Seed<()>, DemoError> {
    let found = seeder
        .adapters
        .tenant_store
        .find_by_slug_in_org(&tenant.slug, &seeder.organization.id)
        .await?
        .ok_or(DemoError::Vanished("a tenant"))?;
    let settings = found.auth_config().settings();
    if offers_authenticators(settings) {
        return Ok(Seed::Found(()));
    }
    let request = UpdateAuthConfigRequest {
        config: TenantAuthConfig::new(with_authenticators(settings.clone()))?,
        proof: seeder.owner_proof().await?,
    };
    let acting = seeder.in_tenant(tenant).await?;
    let update = seeder.state.tenant.settings.update_auth_config.as_ref();
    seeder
        .kept(
            "the tenant's second factors",
            update.execute(&acting.caller, &acting.auditor, request),
        )
        .await?;
    Ok(Seed::Made(()))
}

/// Whether `settings` let people set up an authenticator app.
fn offers_authenticators(settings: &TenantAuthSettings) -> bool {
    settings.mfa_policy != MfaPolicy::Disabled && settings.second_factors.contains(&MfaMethod::Totp)
}

/// `settings`, letting people set up an authenticator app if they wish,
/// and everything else as it was.
fn with_authenticators(mut settings: TenantAuthSettings) -> TenantAuthSettings {
    if settings.mfa_policy == MfaPolicy::Disabled {
        settings.mfa_policy = MfaPolicy::Optional;
    }
    if !settings.second_factors.contains(&MfaMethod::Totp) {
        settings.second_factors.push(MfaMethod::Totp);
    }
    settings
}

#[cfg(test)]
mod tests {
    use ianua_domain::domains::tenant::access::auth_config::TenantAuthConfig;

    use super::*;

    /// A tenant offering nothing comes to offer authenticators and nothing
    /// else changes; one offering them already is left alone.
    #[test]
    fn authenticators_are_offered_and_nothing_else_changes() {
        let before = TenantAuthConfig::default().settings().clone();

        let after = with_authenticators(before.clone());

        assert!(!offers_authenticators(&before));
        assert!(offers_authenticators(&after));
        assert_eq!(after.enabled_methods, before.enabled_methods);
        assert_eq!(with_authenticators(after.clone()), after);
    }
}
