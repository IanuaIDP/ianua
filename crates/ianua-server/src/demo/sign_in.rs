//! Where people sign in to Halcyon's apps: on the tenant's own address at
//! the gateway, through the app the catalogue names, whose sign-in every
//! other app accepts on the same host. A signed-out browser is sent to the
//! sign-in page and back.

use std::collections::BTreeMap;

use ianua_app::listing::{Limit, PageRequest, SortOrder};
use ianua_app::use_case::Command as _;
use ianua_app::use_cases::routing::services::ConfigureAppSignInRequest;
use ianua_app::use_cases::routing::services::sign_in_checks::SignInSettings;
use ianua_domain::domains::routing::service::Service;
use ianua_domain::domains::routing::sign_in::accepted::{AcceptedSignIn, SignInDelivery};
use ianua_domain::domains::routing::sign_in::app::{AppSignIn, AppSignInParams, SignedOutBrowsers};
use ianua_domain::isolation::scope::ResolvedTenant;
use ianua_domain::types::{DomainName, Label, ServiceId, Setting};

use crate::demo::seeder::{DemoTenant, Seed, Seeder};
use crate::demo::{DemoError, catalog};

/// The most services one page of the lookup covers.
const PAGE: Limit = Limit::internal(100);

/// The app people sign in through, signing them in on `host`, unless it
/// already does.
///
/// # Errors
///
/// [`DemoError`] when the services cannot be read, the app is missing, or
/// its sign-in cannot be set.
pub(super) async fn signing_in(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    host: &DomainName,
) -> Result<Seed<ServiceId>, DemoError> {
    let services = services(seeder, tenant).await?;
    let owner = named(&services, catalog::SIGN_IN_SERVICE)?;
    if owner.app_sign_in().is_some() {
        return Ok(Seed::Found(*owner.id()));
    }
    let own = AppSignIn::new(AppSignInParams {
        hosts: vec![host.clone()],
        prefix: Setting::Unset,
        moved: BTreeMap::new(),
        after_sign_in: Setting::Unset,
        signed_out_browsers: SignedOutBrowsers::Redirect,
    })?;
    let settings = SignInSettings {
        own: Setting::Set(own),
        accepted: Setting::Unset,
    };
    configure(seeder, tenant, *owner.id(), settings).await?;
    Ok(Seed::Made(*owner.id()))
}

/// The app `service` named, accepting `owner`'s sign-in on its host,
/// unless it already does.
///
/// # Errors
///
/// [`DemoError`] when the services cannot be read, the app is missing, or
/// its acceptance cannot be set.
pub(super) async fn accepting(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    service: &str,
    owner: ServiceId,
) -> Result<Seed<()>, DemoError> {
    let services = services(seeder, tenant).await?;
    let found = named(&services, service)?;
    if found.accepts_app_sign_in_of() == Some(&owner) {
        return Ok(Seed::Found(()));
    }
    let settings = SignInSettings {
        own: Setting::Unset,
        accepted: Setting::Set(AcceptedSignIn::new(owner, SignInDelivery::SameHost)),
    };
    configure(seeder, tenant, *found.id(), settings).await?;
    Ok(Seed::Made(()))
}

/// The tenant's services.
async fn services(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
) -> Result<Vec<Service<ResolvedTenant>>, DemoError> {
    let page = PageRequest::first(PAGE);
    let listed = seeder
        .adapters
        .service_store
        .list_all(&tenant.scoped(), &SortOrder::default(), &page)
        .await?;
    Ok(listed.items)
}

/// The service called `name` among `services`, which the routing step made.
fn named<'s>(
    services: &'s [Service<ResolvedTenant>],
    name: &str,
) -> Result<&'s Service<ResolvedTenant>, DemoError> {
    let name = Label::new("name", name)?;
    services
        .iter()
        .find(|service| service.name() == &name)
        .ok_or(DemoError::Vanished("an app"))
}

/// Sets `settings` on `service`, as the owner.
async fn configure(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    service: ServiceId,
    settings: SignInSettings,
) -> Result<(), DemoError> {
    let request = ConfigureAppSignInRequest {
        service_id: service,
        settings,
    };
    let acting = seeder.in_tenant(tenant).await?;
    let configure = seeder.state.routing.configure_app_sign_in.as_ref();
    seeder
        .kept(
            "an app's sign-in",
            configure.execute(&acting.caller, &acting.auditor, request),
        )
        .await
}
