//! The demo seeder: a demonstration organization, seeded through the use
//! cases the API serves and nothing else. Development only; the
//! configuration refuses it in production.
//!
//! The organization is founded with its first tenant and owner through the
//! install use case, so it lands on a plan with no limits, and the owner
//! signs in with their password. The seeder reads no mailbox, so that
//! sign-in owes an authenticator app, which the owner sets up through the
//! enrolment use cases; its link is shown once. Everything else is made as
//! the owner: two more tenants, the roles and teams of each, its people, a
//! pipeline with Halcyon's apps behind routes, a webhook, a model provider
//! and agents, the tools the first tenant's agents call its apps through,
//! and a place the organization's notifications are posted. The apps
//! forward to, and the provider points at, what the demo's settings name
//! (`DEMO_UPSTREAM_URL`, `DEMO_MODEL_ENDPOINT`, `DEMO_MODEL`). Every
//! record of it is one a use case raised while doing it, so the audit trail
//! tells the demo's history as it happened; no event or row is built here.
//!
//! Every step looks first and makes only what is missing, so the seeder
//! runs again safely: a run that finds everything signs nobody in and adds
//! nothing. The tenants stay in setup until a server's worker runs it.

mod access;
mod agents;
mod approver;
mod catalog;
mod factors;
mod notifications;
mod owner;
mod people;
mod routing;
mod seeder;
mod sign_in;
mod tenants;
mod tools;
mod webhooks;

use std::sync::Arc;

use ianua_api::state::Deps;
use ianua_app::error::AppError;
use ianua_app::ports::shared::MailSetup;
use ianua_assembly::deps::Adapters;
use ianua_domain::domains::identity::account::address::MailReach;
use ianua_domain::domains::tenant::hosts::{
    PlatformAddressing, PlatformHostParts, PlatformHosts, PlatformLabel, ReadableAddress,
};
use ianua_domain::shared::errors::DomainError;
use ianua_domain::shared::validation::ValidationError;
use ianua_domain::types::{DomainName, GroupId, OtpauthUrl, RoleId, TenantSlug};

pub use self::seeder::Tally;
use self::seeder::{DemoTenant, Seeder};
use self::tenants::Setup;
use crate::api;
use crate::config::Config;
use crate::config::demo::DemoConfig;
use crate::config::deployment::DeploymentConfig;
use crate::error::ServerError;
use crate::platform::Platform;

/// Why the demo could not be seeded.
#[derive(Debug, thiserror::Error)]
pub enum DemoError {
    /// The platform holds an organization that is not the demo's, and the
    /// install use case founds one only on an empty platform.
    #[error(
        "the platform holds another organization; the demo seeds an empty database, \
         so run it against a fresh one"
    )]
    Occupied,
    /// The owner's sign-in opened no session that may act.
    #[error("the demo owner's sign-in {0}")]
    SignIn(&'static str),
    /// A use case refused or failed.
    #[error("{what} could not be made")]
    Refused {
        /// What was being made.
        what: &'static str,
        /// Why.
        #[source]
        cause: AppError,
    },
    /// What a use case just made could not be found again.
    #[error("{0} could not be found again")]
    Vanished(&'static str),
    /// A store could not be read.
    #[error("a store could not be read")]
    Lookup(#[from] DomainError),
    /// A value of the demo's own catalogue does not read.
    #[error("a value of the demo's own does not read")]
    Catalog(#[from] ValidationError),
    /// No code could be read from the authenticator app the owner's sign-in
    /// set up.
    #[error("the owner's authenticator app shows no code")]
    Authenticator(#[source] DomainError),
    /// The demo's settings were not read, which happens only when the
    /// configuration was read for another command.
    #[error("the configuration was not read for the demo command")]
    Unconfigured,
}

/// What a run seeded.
#[derive(Debug)]
pub struct Seeded {
    /// How much was made and how much found.
    pub tally: Tally,
    /// The link of the authenticator app the owner set up as this run
    /// signed them in, shown once so a developer can add it to their own
    /// app. None when nobody signed in.
    pub authenticator: Option<OtpauthUrl>,
    /// The links of the authenticator apps approvers set up as this run
    /// signed them in, each beside the approver's `first.last`, shown once.
    /// An approver whose app was set up before is not among them.
    pub approver_authenticators: Vec<(String, OtpauthUrl)>,
    /// What each tenant's apps are served under at the gateway, in the
    /// order of the catalogue's tenants.
    pub addresses: Vec<TenantAddress>,
}

/// What a tenant's address at the gateway is made of.
#[derive(Debug)]
pub struct TenantAddress {
    /// The organization's slug.
    pub organization: TenantSlug,
    /// The tenant's slug, which the report names it by.
    pub tenant: TenantSlug,
    /// The permanent random label the tenant was given.
    pub label: PlatformLabel,
}

impl TenantAddress {
    /// The tenant's random address under `base`, or none when `shape`
    /// serves no platform addresses.
    #[must_use]
    pub fn host(&self, base: &DomainName, shape: PlatformAddressing) -> Option<DomainName> {
        let parts = PlatformHostParts {
            label: &self.label,
            organization_slug: &self.organization,
            tenant_slug: &self.tenant,
            readable: ReadableAddress::Off,
        };
        PlatformHosts::under(base, parts, shape).stable().cloned()
    }
}

/// The seeder reads no mailbox, so to its sign-ins no mail ever arrives,
/// whatever mail server the deployment has.
struct NoMailbox;

impl MailSetup for NoMailbox {
    fn reach(&self) -> MailReach {
        MailReach::NotSetUp
    }
}

/// Seeds the demonstration organization and says on standard output what
/// was made, where its apps are and how to sign in.
///
/// # Errors
///
/// [`ServerError`] when the adapters cannot be built or a step fails.
pub async fn run(platform: &Platform, config: &Config) -> Result<(), ServerError> {
    let deps = api::deps(platform, config)?;
    let demo = config.demo.as_ref().ok_or(DemoError::Unconfigured)?;
    let seeded = seed(&deps, demo).await?;
    report(&seeded, &config.deployment);
    Ok(())
}

/// Seeds whatever of the demonstration organization is missing, its apps
/// forwarding to and its agents thinking with what `demo` names, and
/// answers how much was made and how much found.
///
/// The owner signs in as on a deployment with no mail server, since the
/// seeder could never follow a mailed link: the sign-in owes an
/// authenticator app, which the owner sets up there and then.
///
/// # Errors
///
/// [`DemoError`] for the first step that failed. What the steps before it
/// made is kept, and a second run carries on from there.
pub async fn seed(deps: &Deps, demo: &DemoConfig) -> Result<Seeded, DemoError> {
    let deps = without_mailbox(deps);
    let state = ianua_api::state::build(&deps);
    let mut tally = Tally::default();
    let organization = tally.count(owner::organization(&deps, &state).await?);
    let seeder = Seeder::new(&deps, state, organization, demo)?;
    let mut addresses = Vec::with_capacity(catalog::TENANTS.len());
    let mut approver_authenticators = Vec::new();
    for (place, seed) in catalog::TENANTS.iter().enumerate() {
        let tenant = tally.count(tenants::tenant(&seeder, seed).await?);
        seed_tenant(&seeder, &mut tally, &tenant, seed).await?;
        if place == 0 {
            seed_tools(&seeder, &mut tally, &tenant).await?;
            tally.count(factors::authenticators(&seeder, &tenant).await?);
            approver_authenticators = seed_approvers(&seeder, &mut tally, &tenant).await?;
        }
        addresses.push(seed_address(&seeder, &mut tally, &tenant).await?);
    }
    tally.count(notifications::destination(&seeder).await?);
    Ok(Seeded {
        tally,
        authenticator: seeder.into_authenticator(),
        approver_authenticators,
        addresses,
    })
}

/// `deps` as the seeder's sign-ins see them, with no mail reaching anyone.
fn without_mailbox(deps: &Deps) -> Deps {
    Deps {
        adapters: Adapters {
            mail_setup: Arc::new(NoMailbox),
            ..deps.adapters.clone()
        },
        ..deps.clone()
    }
}

/// Seeds what one tenant holds.
async fn seed_tenant(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
    seed: &catalog::TenantSeed,
) -> Result<(), DemoError> {
    let teams = seed_teams(seeder, tally, tenant).await?;
    for person in seed.people {
        let team = teams[person.team];
        let user = tally.count(people::person(seeder, tenant, person, team.role).await?);
        tally.count(access::member(seeder, tenant, team.group, user).await?);
    }
    seed_routing(seeder, tally, tenant).await?;
    tally.count(webhooks::webhook(seeder, tenant).await?);
    tally.count(agents::model_provider(seeder, tenant).await?);
    for agent in &catalog::AGENTS {
        tally.count(agents::agent(seeder, tenant, agent).await?);
    }
    Ok(())
}

/// The tenant's address at the gateway, with where people sign in to its
/// apps there seeded once its setup is done; until then it waits for a
/// later run.
async fn seed_address(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
) -> Result<TenantAddress, DemoError> {
    let standing = tenants::standing(seeder, tenant).await?;
    let address = TenantAddress {
        organization: seeder.organization.slug.clone(),
        label: standing.label,
        tenant: tenant.slug.clone(),
    };
    let host = address.host(
        &seeder.settings.base_domain,
        seeder.settings.platform_addressing,
    );
    match (standing.setup, host) {
        (Setup::Done, Some(host)) => seed_sign_in(seeder, tally, tenant, &host).await?,
        (Setup::Done | Setup::Waiting, _) => tally.wait(),
    }
    Ok(address)
}

/// Seeds where people sign in to the tenant's apps: on `host`, through
/// the sign-in app, whose sign-in every other app accepts.
async fn seed_sign_in(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
    host: &DomainName,
) -> Result<(), DemoError> {
    let owner = tally.count(sign_in::signing_in(seeder, tenant, host).await?);
    let others = catalog::SERVICES
        .iter()
        .filter(|service| service.name != catalog::SIGN_IN_SERVICE);
    for service in others {
        tally.count(sign_in::accepting(seeder, tenant, service.name, owner).await?);
    }
    Ok(())
}

/// Seeds the approvers' authenticator apps, and answers the links of those
/// set up now, each beside the approver's `first.last`.
async fn seed_approvers(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
) -> Result<Vec<(String, OtpauthUrl)>, DemoError> {
    let mut links = Vec::new();
    for seed in catalog::APPROVERS {
        let set_up = tally.count(approver::authenticator(seeder, tenant, seed).await?);
        if let Some(link) = set_up {
            links.push((seed.handle(), link));
        }
    }
    Ok(links)
}

/// Seeds the tools the agents call the tenant's apps through.
async fn seed_tools(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
) -> Result<(), DemoError> {
    for seed in &catalog::TOOLS {
        tally.count(tools::tool(seeder, tenant, seed).await?);
    }
    Ok(())
}

/// A team of a tenant: its group, and the role it carries.
#[derive(Clone, Copy)]
struct Team {
    group: GroupId,
    role: RoleId,
}

/// Seeds the tenant's roles and the teams carrying them, and answers the
/// teams in the order of [`catalog::TEAMS`].
async fn seed_teams(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
) -> Result<Vec<Team>, DemoError> {
    for resource in &catalog::RESOURCES {
        tally.count(access::resource_type(seeder, tenant, resource).await?);
    }
    let mut teams = Vec::with_capacity(catalog::TEAMS.len());
    for (role, team) in catalog::ROLES.iter().zip(catalog::TEAMS) {
        let role = tally.count(access::role(seeder, tenant, role).await?);
        let group = tally.count(access::team(seeder, tenant, team).await?);
        tally.count(access::team_role(seeder, tenant, group, role).await?);
        teams.push(Team { group, role });
    }
    Ok(teams)
}

/// Seeds the tenant's pipeline and the services and routes on it, then
/// puts the pipeline in force.
async fn seed_routing(
    seeder: &Seeder<'_>,
    tally: &mut Tally,
    tenant: &DemoTenant,
) -> Result<(), DemoError> {
    let pipeline = tally.count(routing::pipeline(seeder, tenant).await?);
    for seed in &catalog::SERVICES {
        let service = tally.count(routing::service(seeder, tenant, seed).await?);
        let placement = routing::RoutePlacement { service, pipeline };
        tally.count(routing::route(seeder, tenant, seed, &placement).await?);
    }
    tally.count(routing::in_force(seeder, tenant, pipeline).await?);
    Ok(())
}

/// Says on standard output what the run did, where each tenant's apps are
/// and how to sign in. The address lines read `<tenant> apps <host>`, one
/// a tenant, so a script can pick one out.
fn report(seeded: &Seeded, deployment: &DeploymentConfig) {
    println!(
        "Demo organization '{}': made {} pieces, found {} there already.",
        catalog::ORGANIZATION_SLUG,
        seeded.tally.made,
        seeded.tally.found
    );
    report_addresses(seeded, deployment);
    report_authenticators(seeded);
    report_sign_in(seeded.tally);
}

/// Says where each tenant's apps are, one `<tenant> apps <host>` line each.
fn report_addresses(seeded: &Seeded, deployment: &DeploymentConfig) {
    println!();
    for address in &seeded.addresses {
        let host = address.host(&deployment.base_domain, deployment.platform_addressing);
        match host {
            Some(host) => println!("{} apps {}", address.tenant.as_str(), host.as_str()),
            None => println!(
                "{} apps only on its own domains: platform addresses are off",
                address.tenant.as_str()
            ),
        }
    }
}

/// Shows, once, the links of the authenticator apps this run set up, one
/// `<whose> <link>` line each.
fn report_authenticators(seeded: &Seeded) {
    let owner = seeded
        .authenticator
        .iter()
        .map(|link| ("owner", link.as_str()));
    let approvers = seeded
        .approver_authenticators
        .iter()
        .map(|(handle, link)| (handle.as_str(), link.as_str()));
    let set_up: Vec<_> = owner.chain(approvers).collect();
    if !set_up.is_empty() {
        println!();
        println!("Sign-ins set up authenticator apps. Add them to yours with these links,");
        println!("which are shown only now:");
    }
    for (whose, link) in set_up {
        println!("  {whose} {link}");
    }
}

/// Says how to sign in, what to start next, and whether a later run has
/// anything left to seed.
fn report_sign_in(tally: Tally) {
    println!();
    println!(
        "Every demo account signs in with the password {}.",
        catalog::PASSWORD
    );
    println!(
        "The owner, {}, signs in at POST /api/v1/login and reaches every tenant.",
        catalog::OWNER_EMAIL
    );
    println!(
        "Tenant users sign in at POST /api/v1/organizations/{}/tenants/{{tenant}}/login, \
         such as liam.becker@{} in 'production'.",
        catalog::ORGANIZATION_SLUG,
        catalog::MAIL_DOMAIN
    );
    println!();
    println!("Start the server next: its worker finishes the tenants' setup and delivers");
    println!("the seeded events, which fill the activity feeds and notifications.");
    if tally.waiting > 0 {
        println!(
            "{} tenants were still being set up, so where people sign in to their apps is",
            tally.waiting
        );
        println!("not seeded yet: run the demo again once the server has set them up.");
    }
}
