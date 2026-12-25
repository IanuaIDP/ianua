//! What a delegation, a token or a template may do, on the wire: HTTP
//! permissions, messaging topics, resources and MCP tools, and the request
//! budget that caps it.

use ianua_domain::domains::agents::authority::capability::{
    AgentBudget, CapabilitySet, McpGrant, McpResourcePattern, McpTool, McpToolPattern, PubSub,
    Relation, ResourceCapability, ResourceRef, TopicCapability, TopicPattern,
};
use ianua_domain::domains::authorization::permission::{CustomPermission, SystemPermission};
use ianua_domain::message;
use ianua_domain::types::{ActionClass, Seconds};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Publish and subscribe rights on a topic.
#[derive(Clone, Copy, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PubSubDto {
    /// May publish only.
    Publish,
    /// May subscribe only.
    Subscribe,
    /// May publish and subscribe.
    Both,
}

impl From<PubSubDto> for PubSub {
    fn from(rights: PubSubDto) -> Self {
        match rights {
            PubSubDto::Publish => Self::Publish,
            PubSubDto::Subscribe => Self::Subscribe,
            PubSubDto::Both => Self::Both,
        }
    }
}

impl From<PubSub> for PubSubDto {
    fn from(rights: PubSub) -> Self {
        match rights {
            PubSub::Publish => Self::Publish,
            PubSub::Subscribe => Self::Subscribe,
            PubSub::Both => Self::Both,
        }
    }
}

/// A messaging capability: a topic pattern and pub/sub rights.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
pub(crate) struct TopicCapabilityDto {
    /// Tenant-relative topic pattern, such as `agents.*` or `agents.>`.
    pub topic: String,
    /// Publish and subscribe rights.
    pub rights: PubSubDto,
}

impl TopicCapabilityDto {
    /// The topic pattern and rights named, refused when the pattern is not
    /// a valid one.
    fn to_domain(&self) -> Result<TopicCapability, ApiError> {
        let pattern = TopicPattern::new(self.topic.as_str()).map_err(|e| {
            ApiError::validation(message!(
                "api-invalid-topic",
                format!("invalid topic '{}': {e}", self.topic)
            ))
        })?;
        Ok(TopicCapability::new(pattern, self.rights.into()))
    }
}

impl From<&TopicCapability> for TopicCapabilityDto {
    fn from(capability: &TopicCapability) -> Self {
        Self {
            topic: capability.pattern().as_str().to_owned(),
            rights: capability.rights().into(),
        }
    }
}

/// A resource-scoped capability: a relation on an object.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
pub(crate) struct ResourceCapabilityDto {
    /// The relation held on the object, such as `reader` or `owner`.
    pub relation: String,
    /// The object reference, such as `calendar:abc123`.
    pub resource: String,
}

impl ResourceCapabilityDto {
    /// The relation and object named.
    ///
    /// # Errors
    ///
    /// - A validation error when the relation or the object reference is
    ///   not valid.
    pub(crate) fn parts(&self) -> Result<(Relation, ResourceRef), ApiError> {
        Ok((
            Relation::new(self.relation.as_str()).map_err(ApiError::validation)?,
            ResourceRef::new(self.resource.as_str()).map_err(ApiError::validation)?,
        ))
    }

    /// The capability named.
    ///
    /// # Errors
    ///
    /// - A validation error when the relation or the object reference is
    ///   not valid.
    pub(crate) fn to_domain(&self) -> Result<ResourceCapability, ApiError> {
        let (relation, resource) = self.parts()?;
        Ok(ResourceCapability::new(relation, resource))
    }
}

impl From<&ResourceCapability> for ResourceCapabilityDto {
    fn from(capability: &ResourceCapability) -> Self {
        Self {
            relation: capability.relation().as_str().to_owned(),
            resource: capability.resource_ref().as_str().to_owned(),
        }
    }
}

/// A set of capabilities: HTTP permissions, messaging topics, resources and
/// what an MCP server offers.
#[derive(Default, Deserialize, Serialize, utoipa::ToSchema)]
pub(crate) struct CapabilitySetDto {
    /// Permissions as `domain:action` strings: the platform's own, such as
    /// `routing:view`, and the tenant's app permissions that its routes ask
    /// for, such as `refunds:issue`. A name the platform knows is its own.
    #[serde(default)]
    pub http: Vec<String>,
    /// Messaging capabilities.
    #[serde(default)]
    pub messaging: Vec<TopicCapabilityDto>,
    /// Resource-scoped capabilities.
    #[serde(default)]
    pub resources: Vec<ResourceCapabilityDto>,
    /// MCP tools this set may call, as names or `prefix_*` patterns.
    ///
    /// Empty grants none: under MCP every tool call is one method on one
    /// path, so a delegation that names no tool can call no tool. A tool
    /// granted from what someone holds takes the classes of action it is
    /// held with there.
    #[serde(default)]
    pub tools: Vec<String>,
    /// MCP resources this set may read, as URIs or `prefix*` patterns.
    ///
    /// Separate from `tools` because reading content is a separate
    /// authority from acting, and it is the surface a prompt injection
    /// arrives on.
    #[serde(default)]
    pub mcp_resources: Vec<String>,
    /// MCP prompts this set may fetch, as names or `prefix_*` patterns.
    #[serde(default)]
    pub mcp_prompts: Vec<String>,
}

impl CapabilitySetDto {
    /// The capability set named.
    ///
    /// An asked-for MCP tool is labelled a read: a grant cut from what
    /// someone holds takes on every class the holder's entry carries, so
    /// the label can only add to them, never hide one.
    ///
    /// # Errors
    ///
    /// - A validation error naming the first permission, topic, resource or
    ///   pattern that is not valid.
    pub(crate) fn to_domain(&self) -> Result<CapabilitySet, ApiError> {
        let mut http = Vec::new();
        let mut app = Vec::new();
        for name in &self.http {
            match Permission::read(name)? {
                Permission::Platform(permission) => http.push(permission),
                Permission::App(permission) => app.push(permission),
            }
        }
        let messaging = self
            .messaging
            .iter()
            .map(TopicCapabilityDto::to_domain)
            .collect::<Result<Vec<_>, _>>()?;
        let resources = self
            .resources
            .iter()
            .map(ResourceCapabilityDto::to_domain)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(CapabilitySet::new(http, messaging)
            .with_app_permissions(app)
            .with_resources(resources)
            .with_mcp(self.mcp()?))
    }

    /// The MCP part of the set.
    fn mcp(&self) -> Result<McpGrant, ApiError> {
        let tools = name_patterns(&self.tools, "tool")?
            .into_iter()
            .map(|pattern| McpTool::new(pattern, ActionClass::Read))
            .collect();
        let resources = self
            .mcp_resources
            .iter()
            .map(|uri| {
                McpResourcePattern::new(uri.as_str()).map_err(|e| {
                    ApiError::validation(message!(
                        "api-invalid-resource-pattern",
                        format!("invalid resource pattern '{uri}': {e}")
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let prompts = name_patterns(&self.mcp_prompts, "prompt")?;
        Ok(McpGrant::new(tools, resources, prompts))
    }
}

impl From<&CapabilitySet> for CapabilitySetDto {
    fn from(caps: &CapabilitySet) -> Self {
        Self {
            http: permission_names(caps),
            messaging: caps
                .messaging()
                .iter()
                .map(TopicCapabilityDto::from)
                .collect(),
            resources: caps
                .resources()
                .iter()
                .map(ResourceCapabilityDto::from)
                .collect(),
            tools: tool_patterns(caps.mcp().tools()),
            mcp_resources: caps
                .mcp()
                .resources()
                .iter()
                .map(|pattern| pattern.as_str().to_owned())
                .collect(),
            mcp_prompts: caps
                .mcp()
                .prompts()
                .iter()
                .map(|pattern| pattern.as_str().to_owned())
                .collect(),
        }
    }
}

/// The permissions `caps` grants as the wire names them: the platform's
/// without their `idp:` prefix, then the tenant's app permissions.
fn permission_names(caps: &CapabilitySet) -> Vec<String> {
    caps.http()
        .iter()
        .map(|p| p.to_string().trim_start_matches("idp:").to_owned())
        .chain(caps.app_permissions().iter().map(ToString::to_string))
        .collect()
}

/// Tool patterns once each, preserving the order of their first grant.
fn tool_patterns(granted: &[McpTool]) -> Vec<String> {
    let mut tools: Vec<String> = Vec::new();
    for tool in granted {
        let pattern = tool.pattern().as_str();
        if !tools.iter().any(|seen| seen == pattern) {
            tools.push(pattern.to_owned());
        }
    }
    tools
}

/// Parses tool or prompt name patterns, naming the kind on failure.
fn name_patterns(values: &[String], kind: &str) -> Result<Vec<McpToolPattern>, ApiError> {
    values
        .iter()
        .map(|name| {
            McpToolPattern::new(name.as_str()).map_err(|e| {
                ApiError::validation(message!(
                    "api-invalid-pattern",
                    format!("invalid {kind} pattern '{name}': {e}")
                ))
            })
        })
        .collect()
}

/// A request budget: how many requests a token may make per window.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
pub(crate) struct BudgetDto {
    /// Maximum number of requests per window.
    pub max_requests: u32,
    /// Rolling window length, in seconds.
    pub window_seconds: u32,
    /// Requests counted in the current window, when the proxy's live
    /// counter could be read. Left out when the delegation was never used,
    /// or the counter did not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_requests: Option<u32>,
}

impl BudgetDto {
    /// The budget named.
    ///
    /// # Errors
    ///
    /// - A validation error when the window is zero.
    pub(crate) fn to_domain(&self) -> Result<AgentBudget, ApiError> {
        AgentBudget::new(Seconds::new(self.window_seconds))
            .map(|budget| budget.with_max_requests(self.max_requests))
            .map_err(ApiError::validation)
    }

    /// `budget` on the wire, when it caps requests; its use not read.
    #[must_use]
    pub(crate) fn of(budget: &AgentBudget) -> Option<Self> {
        budget.max_requests().limit().map(|max_requests| Self {
            max_requests: *max_requests,
            window_seconds: budget.window_seconds().get(),
            used_requests: None,
        })
    }

    /// This budget with `used_requests` counted against it.
    #[must_use]
    pub(crate) fn used(mut self, used_requests: Option<u32>) -> Self {
        self.used_requests = used_requests;
        self
    }
}

/// One permission a grant names: the platform's own, or one of the tenant's
/// app permissions its routes ask for.
enum Permission {
    /// One the platform defines, such as `routing:view`.
    Platform(SystemPermission),
    /// One the tenant's apps define, such as `refunds:issue`.
    App(CustomPermission),
}

impl Permission {
    /// The permission `name` names: the platform's when it knows the name,
    /// else the tenant's.
    ///
    /// # Errors
    ///
    /// A validation error when `name` is neither.
    fn read(name: &str) -> Result<Self, ApiError> {
        if let Some(permission) = SystemPermission::parse(name) {
            return Ok(Self::Platform(permission));
        }
        CustomPermission::parse(name).map(Self::App).ok_or_else(|| {
            ApiError::validation(message!(
                "api-unknown-permission",
                format!("unknown permission: {name}")
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant naming a platform permission, an app permission and junk:
    /// each of the first two lands in its own part, and junk is refused.
    #[test]
    fn a_grant_reads_platform_and_app_permissions_apart() {
        let asked = CapabilitySetDto {
            http: vec!["routing:view".to_owned(), "refunds:issue".to_owned()],
            ..CapabilitySetDto::default()
        };
        let junk = CapabilitySetDto {
            http: vec!["not a permission".to_owned()],
            ..CapabilitySetDto::default()
        };

        let Ok(granted) = asked.to_domain() else {
            panic!("a platform and an app permission read");
        };

        assert_eq!(granted.http().len(), 1);
        assert_eq!(granted.app_permissions()[0].to_string(), "refunds:issue");
        assert!(junk.to_domain().is_err());
        assert_eq!(
            CapabilitySetDto::from(&granted).http,
            ["routing:view", "refunds:issue"]
        );
    }
}
