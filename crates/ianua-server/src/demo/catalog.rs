//! What the demonstration organization holds: Halcyon Freight, a freight
//! forwarder with three tenants, the people in each and the teams they
//! work in, the roles those teams carry, its internal apps behind routes,
//! the tools its agents call them through, a webhook, a model provider and
//! two agents, and a place its notifications are posted.
//!
//! Fixed, never drawn at random, so a second run finds everything the
//! first made by name. Every person's address is under `example.com`,
//! which no mail can reach. Where the apps and the model are is a setting
//! ([`DemoConfig`](crate::config::demo::DemoConfig)).

use ianua_domain::domains::authorization::permission::{
    AgentAction, DataAccessAction, RoutingAction, SystemPermission, UserAction, WorkflowAction,
};
use ianua_domain::types::ActionClass;

/// The organization's name; its slug is made from it.
pub(super) const ORGANIZATION: &str = "Halcyon Freight";

/// The slug the install use case makes from [`ORGANIZATION`].
pub(super) const ORGANIZATION_SLUG: &str = "halcyon-freight";

/// The owner's address, which is also how they sign in.
pub(super) const OWNER_EMAIL: &str = "olivia.hart@halcyon.example.com";

/// The owner's name.
pub(super) const OWNER_NAME: &str = "Olivia Hart";

/// The password of every demo account, printed when the seeder is done:
/// a development convenience the configuration keeps out of production.
pub(super) const PASSWORD: &str = "Harbor-Lantern-4417";

/// The domain every demo person's address is under.
pub(super) const MAIL_DOMAIN: &str = "halcyon.example.com";

/// What the seeder says it is, in every record it leaves.
pub(super) const USER_AGENT: &str = "ianua demo seeder";

/// The time zone every tenant starts in.
pub(super) const TIMEZONE: &str = "Europe/Amsterdam";

/// The language every tenant starts with.
pub(super) const LOCALE: &str = "en-US";

/// A tenant of the organization.
pub(super) struct TenantSeed {
    /// The display label used when the demo tenant is created.
    pub(super) name: &'static str,
    /// Its slug, made from the name.
    pub(super) slug: &'static str,
    /// The account fixtures to create inside this tenant's isolation boundary.
    pub(super) people: &'static [PersonSeed],
}

/// The tenants. The first is the one the organization is founded with.
pub(super) const TENANTS: [TenantSeed; 3] = [
    TenantSeed {
        name: "Production",
        slug: "production",
        people: PEOPLE.split_at(10).0,
    },
    TenantSeed {
        name: "EU Region",
        slug: "eu-region",
        people: PEOPLE.split_at(10).1.split_at(6).0,
    },
    TenantSeed {
        name: "Customer Portal",
        slug: "customer-portal",
        people: PEOPLE.split_at(16).1,
    },
];

/// A role the tenant's teams carry.
pub(super) struct RoleSeed {
    /// Its name, which the starting roles do not use.
    pub(super) name: &'static str,
    /// What it grants in the platform.
    pub(super) permissions: &'static [SystemPermission],
    /// What it grants in Halcyon's own apps, as `resource:action`.
    pub(super) app_permissions: &'static [AppPermission],
}

/// A permission Halcyon's apps define, which a route can ask for.
#[derive(Clone, Copy)]
pub(super) struct AppPermission {
    /// What it is about, such as `refunds`.
    pub(super) resource: &'static str,
    /// What it lets one do there, such as `issue`.
    pub(super) action: &'static str,
}

/// Issuing a refund, which only Operations may do.
pub(super) const ISSUE_REFUNDS: AppPermission = AppPermission {
    resource: "refunds",
    action: "issue",
};

/// A kind of thing in Halcyon's apps that permissions are about, declared
/// in the tenant's catalogue before any role may grant an action on it.
pub(super) struct ResourceSeed {
    /// The key permissions name it by, such as `refunds`.
    pub(super) key: &'static str,
    /// The name an administrator sees.
    pub(super) name: &'static str,
    /// What it is.
    pub(super) description: &'static str,
    /// Its actions: each key, and the name an administrator sees.
    pub(super) actions: &'static [(&'static str, &'static str)],
}

/// The kinds of thing Halcyon's permissions are about.
pub(super) const RESOURCES: [ResourceSeed; 1] = [ResourceSeed {
    key: ISSUE_REFUNDS.resource,
    name: "Refunds",
    description: "Money paid back to a customer against an order",
    actions: &[(ISSUE_REFUNDS.action, "Issue refunds")],
}];

/// The roles, one for each team in [`TEAMS`], in the same order.
pub(super) const ROLES: [RoleSeed; 4] = [
    RoleSeed {
        name: "Operations Lead",
        permissions: &[
            SystemPermission::ManageUsers,
            SystemPermission::ManageRoles,
            SystemPermission::ViewAuditLog,
            SystemPermission::ManageAgents,
            SystemPermission::Agents(AgentAction::Approve),
        ],
        app_permissions: &[ISSUE_REFUNDS],
    },
    RoleSeed {
        name: "Developer",
        permissions: &[
            SystemPermission::ManageRouting,
            SystemPermission::ManageWebhooks,
            SystemPermission::ManageAgents,
            SystemPermission::ViewMetrics,
        ],
        app_permissions: &[],
    },
    RoleSeed {
        name: "Support",
        permissions: &[
            SystemPermission::Users(UserAction::View),
            SystemPermission::Routing(RoutingAction::View),
            SystemPermission::ViewAuditLog,
        ],
        app_permissions: &[],
    },
    RoleSeed {
        name: "Auditor",
        permissions: &[
            SystemPermission::ViewAuditLog,
            SystemPermission::ExportAuditLog,
            SystemPermission::Agents(AgentAction::View),
            SystemPermission::Agents(AgentAction::Approve),
            SystemPermission::Workflows(WorkflowAction::Approve),
            SystemPermission::Data(DataAccessAction::Confidential),
        ],
        app_permissions: &[],
    },
];

/// The teams, each a group carrying the role of the same place in
/// [`ROLES`].
pub(super) const TEAMS: [&str; 4] = [
    "Operations",
    "Engineering",
    "Customer Support",
    "Compliance",
];

/// A person in a tenant.
pub(super) struct PersonSeed {
    /// Their first name.
    pub(super) first: &'static str,
    /// Their last name.
    pub(super) last: &'static str,
    /// Their team's place in [`TEAMS`].
    pub(super) team: usize,
}

const fn person(first: &'static str, last: &'static str, team: usize) -> PersonSeed {
    PersonSeed { first, last, team }
}

/// Everyone, split between the tenants by [`TENANTS`].
const PEOPLE: &[PersonSeed] = &[
    person("Liam", "Becker", 0),
    person("Sofia", "Jansen", 1),
    person("Noah", "Okafor", 1),
    person("Emma", "Lindqvist", 2),
    person("Mateo", "Rossi", 2),
    person("Aisha", "Rahman", 3),
    person("Lucas", "Moreau", 1),
    person("Mia", "Novak", 2),
    person("Ethan", "Kowalski", 0),
    person("Hana", "Sato", 1),
    person("Jonas", "Weber", 0),
    person("Clara", "Dubois", 1),
    person("Felix", "Andersen", 2),
    person("Ines", "Ferreira", 3),
    person("Omar", "Haddad", 1),
    person("Lea", "Schmidt", 2),
    person("Daniel", "Murphy", 0),
    person("Priya", "Nair", 1),
    person("Tomas", "Horvat", 2),
    person("Yara", "Costa", 2),
    person("Ben", "Fischer", 3),
    person("Nora", "Berg", 1),
];

/// One of Halcyon's apps as the tenant's routing holds it: the service
/// forwarding to the backend, and the route in front of it.
pub(super) struct ServiceSeed {
    /// The service's name.
    pub(super) name: &'static str,
    /// The audience a token must name to sign in on its route.
    pub(super) audience: &'static str,
    /// The route's name.
    pub(super) route: &'static str,
    /// The path the route answers.
    pub(super) path: &'static str,
    /// The route's place among the others, lower first.
    pub(super) priority: u16,
    /// What a request on the route does, which an agent run's purpose and
    /// approvals are judged by.
    pub(super) action: ActionClass,
    /// The permission a caller must hold, or none for anyone signed in.
    pub(super) requires: Option<AppPermission>,
}

/// Halcyon's apps, each behind one route, all served by one backend.
pub(super) const SERVICES: [ServiceSeed; 7] = [
    ServiceSeed {
        name: "Orders",
        audience: "orders-api",
        route: "Orders",
        path: "/api/orders/*",
        priority: 10,
        action: ActionClass::Read,
        requires: None,
    },
    ServiceSeed {
        name: "Shipments",
        audience: "shipments-api",
        route: "Shipments",
        path: "/api/shipments/*",
        priority: 20,
        action: ActionClass::Read,
        requires: None,
    },
    ServiceSeed {
        name: "Customers",
        audience: "customers-api",
        route: "Customers",
        path: "/api/customers/*",
        priority: 30,
        action: ActionClass::Read,
        requires: None,
    },
    ServiceSeed {
        name: "Customer Notices",
        audience: "notices-api",
        route: "Customer Notices",
        path: "/api/shipments/{id}/notify-customer",
        priority: 15,
        action: ActionClass::Communicate,
        requires: None,
    },
    ServiceSeed {
        name: "Invoices",
        audience: "invoices-api",
        route: "Invoices",
        path: "/api/invoices/*",
        priority: 50,
        action: ActionClass::Write,
        requires: None,
    },
    ServiceSeed {
        name: "Refunds",
        audience: "refunds-api",
        route: "Refunds",
        path: "/api/refunds/*",
        priority: 60,
        action: ActionClass::Financial,
        requires: Some(ISSUE_REFUNDS),
    },
    ServiceSeed {
        name: "Reports",
        audience: "reports",
        route: "Reports",
        path: "/reports/*",
        priority: 70,
        action: ActionClass::Read,
        requires: None,
    },
];

/// The app people sign in through, by its name in [`SERVICES`]. Every
/// other app accepts its sign-in on the same host.
pub(super) const SIGN_IN_SERVICE: &str = "Orders";

/// A tool Halcyon's agents call one of its apps through.
pub(super) struct ToolSeed {
    /// The name the model calls it by.
    pub(super) name: &'static str,
    /// What the model is told it does.
    pub(super) description: &'static str,
    /// The HTTP method it calls with.
    pub(super) method: &'static str,
    /// The path it calls, each `{part}` filled from the model's arguments.
    pub(super) path: &'static str,
    /// The JSON schema of the arguments.
    pub(super) schema: &'static str,
    /// The route it calls, by its name in [`SERVICES`].
    pub(super) route: &'static str,
}

/// The tools, registered in the first tenant, where the agents work.
pub(super) const TOOLS: [ToolSeed; 7] = [
    ToolSeed {
        name: "list_shipments",
        description: "Lists shipments. Pass status \"delayed\" to see only the late ones, each with the reason and the new arrival estimate.",
        method: "GET",
        path: "/api/shipments",
        schema: r#"{"type":"object","properties":{"status":{"type":"string","enum":["delayed","in_transit","delivered"]}},"additionalProperties":false}"#,
        route: "Shipments",
    },
    ToolSeed {
        name: "get_shipment",
        description: "Reads one shipment by its id, such as SH-1042: its order, customer, lane, status, delay reason and estimate.",
        method: "GET",
        path: "/api/shipments/{id}",
        schema: r#"{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}"#,
        route: "Shipments",
    },
    ToolSeed {
        name: "get_order",
        description: "Reads one order by its id, such as HF-24817: its customer, lane, amount in EUR and status.",
        method: "GET",
        path: "/api/orders/{id}",
        schema: r#"{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}"#,
        route: "Orders",
    },
    ToolSeed {
        name: "get_customer",
        description: "Reads one customer by its id: company, contact person, country and account tier.",
        method: "GET",
        path: "/api/customers/{id}",
        schema: r#"{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}"#,
        route: "Customers",
    },
    ToolSeed {
        name: "send_customer_notice",
        description: "Sends the customer of a shipment a short notice. Be honest about the delay and its reason, give the new estimate, and keep it under 600 characters.",
        method: "POST",
        path: "/api/shipments/{id}/notify-customer",
        schema: r#"{"type":"object","properties":{"id":{"type":"string","description":"The shipment's id, such as SH-7301"},"message":{"type":"string","maxLength":1000}},"required":["id","message"],"additionalProperties":false}"#,
        route: "Customer Notices",
    },
    ToolSeed {
        name: "draft_invoice",
        description: "Drafts the invoice for a delivered order, with VAT for the customer's country. Drafting sends nothing.",
        method: "POST",
        path: "/api/invoices/drafts",
        schema: r#"{"type":"object","properties":{"order_id":{"type":"string"}},"required":["order_id"],"additionalProperties":false}"#,
        route: "Invoices",
    },
    ToolSeed {
        name: "issue_refund",
        description: "Refunds part or all of an order to the customer, in EUR, with the reason. Moves money.",
        method: "POST",
        path: "/api/refunds",
        schema: r#"{"type":"object","properties":{"order_id":{"type":"string"},"amount_eur":{"type":"number","exclusiveMinimum":0},"reason":{"type":"string"}},"required":["order_id","amount_eur","reason"],"additionalProperties":false}"#,
        route: "Refunds",
    },
];

/// The pipeline every route runs.
pub(super) const PIPELINE: &str = "Default";

/// Where each tenant's webhook posts, its slug after the last slash.
pub(super) const WEBHOOK_BASE: &str = "https://hooks.example.com/ianua";

/// What the webhook is for.
pub(super) const WEBHOOK_DESCRIPTION: &str =
    "Tells the warehouse system about new people and roles";

/// The name of the model provider agents run on. Where it is and which
/// model it serves are settings.
pub(super) const PROVIDER: &str = "Halcyon Models";

/// What the provider is priced at per million tokens sent and written, in
/// millionths of a euro: what a hosted model of its kind charges, so a
/// run's spending and its cap read as they would there, though a model on
/// the company's own machine costs nothing per call.
pub(super) const PRICE_IN_MICROS: u64 = 3_000_000;
pub(super) const PRICE_OUT_MICROS: u64 = 15_000_000;

/// An agent of the tenant.
pub(super) struct AgentSeed {
    /// The display label shown for this seeded machine identity.
    pub(super) name: &'static str,
    /// What it does.
    pub(super) description: &'static str,
}

/// The agents.
pub(super) const AGENTS: [AgentSeed; 2] = [
    AgentSeed {
        name: "Shipment Tracker",
        description: "Finds late shipments and tells each customer why and when",
    },
    AgentSeed {
        name: "Invoice Assistant",
        description: "Drafts invoices from delivered orders and proposes refunds",
    },
];

/// The colleagues who co-sign what agents and workflows wait on, in the
/// first tenant: an agent's money movement needs two people, each with a
/// fresh authenticator code, and neither may be the agent's owner or the
/// person who delegated to it. Their addresses are made from these names
/// as every person's is.
pub(super) const APPROVERS: [ApproverSeed; 2] = [
    ApproverSeed {
        first: "aisha",
        last: "rahman",
    },
    ApproverSeed {
        first: "ethan",
        last: "kowalski",
    },
];

/// A colleague who co-signs, by the names their address is made from.
#[derive(Clone, Copy)]
pub(super) struct ApproverSeed {
    /// Their first name, in lower case.
    pub(super) first: &'static str,
    /// Their last name, in lower case.
    pub(super) last: &'static str,
}

impl ApproverSeed {
    /// The first part of their address, `first.last`, which the report and
    /// the presenter's tools name them by.
    pub(super) fn handle(self) -> String {
        format!("{}.{}", self.first, self.last)
    }
}

/// The place the organization's notifications are posted.
pub(super) const DESTINATION: &str = "Operations Webhook";

/// Where it posts.
pub(super) const DESTINATION_URL: &str = "https://hooks.example.com/ianua/notifications";

#[cfg(test)]
mod tests {
    use super::*;

    /// Every person lands in exactly one tenant, and on a team that exists.
    #[test]
    fn every_person_lands_in_one_tenant_on_a_team_that_exists() {
        let placed: usize = TENANTS.iter().map(|tenant| tenant.people.len()).sum();

        assert_eq!(placed, PEOPLE.len());
        assert!(PEOPLE.iter().all(|person| person.team < TEAMS.len()));
    }

    /// Every tool calls a route the catalogue makes, and its schema reads
    /// as a JSON object schema.
    #[test]
    fn every_tool_calls_a_known_route_with_a_readable_schema() {
        for tool in &TOOLS {
            assert!(
                SERVICES.iter().any(|service| service.route == tool.route),
                "{} calls {}",
                tool.name,
                tool.route
            );
            let schema: serde_json::Value = serde_json::from_str(tool.schema).unwrap();
            assert_eq!(schema["type"], "object", "{}", tool.name);
        }
    }

    /// Every demo role name differs from each tenant starting-role name.
    #[test]
    fn no_demo_role_takes_a_starting_role_name() {
        use ianua_domain::domains::authorization::role::starting::StartingRole;

        for starting in StartingRole::ALL {
            assert!(ROLES.iter().all(|role| role.name != starting.name()));
        }
    }
}
