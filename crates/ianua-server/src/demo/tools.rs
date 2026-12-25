//! The tools the tenant's agents call its apps through, each over one of
//! its routes, whose classes it takes.

use ianua_app::listing::{Limit, PageRequest, SortOrder};
use ianua_app::use_case::Command as _;
use ianua_app::use_cases::agents::tools::RegisterRequest;
use ianua_domain::domains::agents::execution::tool::{
    ToolDescription, ToolMethod, ToolName, ToolPath, ToolSchema,
};
use ianua_domain::types::{AgentToolId, Label, RouteId};

use crate::demo::DemoError;
use crate::demo::catalog::ToolSeed;
use crate::demo::seeder::{DemoTenant, Seed, Seeder};

/// The most routes one page of the lookup covers.
const PAGE: Limit = Limit::internal(100);

/// The tool `seed` names, found by its name or registered by the owner
/// over the route the catalogue names, who is then given its use.
///
/// # Errors
///
/// [`DemoError`] when the tools or routes cannot be read, the route is
/// missing, or the tool cannot be registered.
pub(super) async fn tool(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    seed: &ToolSeed,
) -> Result<Seed<AgentToolId>, DemoError> {
    let name = ToolName::new(seed.name)?;
    let tools = seeder.adapters.tool_store.list(&tenant.scoped()).await?;
    if let Some(found) = tools.iter().find(|tool| tool.name() == &name) {
        return Ok(Seed::Found(*found.id()));
    }
    let request = RegisterRequest {
        name,
        description: ToolDescription::new(seed.description)?,
        schema: ToolSchema::new(seed.schema)?,
        method: ToolMethod::parse(seed.method)?,
        path: ToolPath::new(seed.path)?,
        route_id: route_named(seeder, tenant, seed.route).await?,
    };
    let acting = seeder.in_tenant(tenant).await?;
    let register = seeder.state.agents.tools.register.as_ref();
    let id = seeder
        .kept(
            "a tool",
            register.execute(&acting.caller, &acting.auditor, request),
        )
        .await?;
    Ok(Seed::Made(id))
}

/// The tenant's route called `name`, which the routing step made.
async fn route_named(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    name: &str,
) -> Result<RouteId, DemoError> {
    let name = Label::new("name", name)?;
    let page = PageRequest::first(PAGE);
    let listed = seeder
        .adapters
        .route_store
        .list_all(&tenant.scoped(), None, &SortOrder::default(), &page)
        .await?;
    listed
        .items
        .iter()
        .find(|route| route.name() == &name)
        .map(|route| *route.id())
        .ok_or(DemoError::Vanished("a tool's route"))
}
