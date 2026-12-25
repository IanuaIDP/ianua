//! The colleagues who co-sign what agents wait on: each signed in once,
//! through the tenant's own password sign-in, and given an authenticator
//! app through the enrolment use cases, either the one that sign-in owes
//! or, when it owes none, one set up signed in with their password typed
//! again. Its link is shown once.

use ianua_app::auditor::RequestAuditor;
use ianua_app::context::{CallerContext, CallerIdentity, Credential};
use ianua_app::services::authentication::fresh_proof::ReenteredProof;
use ianua_app::services::authentication::sign_in_gate::ClientOrigin;
use ianua_app::use_case::Command as _;
use ianua_app::use_cases::authentication::mfa::{
    ConfirmRequest, FactorSetter, PendingSignIn, SetupProof,
};
use ianua_app::use_cases::authentication::password::{
    LoginAttempt, LoginTenant, TenantLoginOutcome, TenantLoginRequest, TenantLoginSuccess,
};
use ianua_domain::domains::authentication::mfa::owed::SecondFactor;
use ianua_domain::shared::clock;
use ianua_domain::shared::security::secret::Secret;
use ianua_domain::types::{Email, Fact, OtpauthUrl, UserId};
use ianua_infra::crypto::TotpMfaVerifier;

use crate::demo::catalog::ApproverSeed;
use crate::demo::seeder::{DemoTenant, Seed, Seeder};
use crate::demo::{DemoError, catalog};

/// The authenticator app of `approver`,
/// found set up already or set up now through their own sign-in, with the
/// link to show once.
///
/// # Errors
///
/// - [`DemoError::Vanished`] when the approver is not among the tenant's
///   people.
/// - [`DemoError::SignIn`] when the sign-in owes something other than an
///   authenticator app to set up.
/// - [`DemoError::Refused`] when the sign-in or the setup is refused.
pub(super) async fn authenticator(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    approver: ApproverSeed,
) -> Result<Seed<Option<OtpauthUrl>>, DemoError> {
    let email = Email::new(format!("{}@{}", approver.handle(), catalog::MAIL_DOMAIN))?;
    let user = seeder
        .adapters
        .user_store
        .find_by_email(&tenant.scoped(), &email)
        .await?
        .ok_or(DemoError::Vanished("the approver"))?;
    if has_authenticator(seeder, tenant, *user.id()).await? {
        return Ok(Seed::Found(None));
    }
    let signed_in = sign_in(seeder, tenant, email).await?;
    let setup = setup_for(seeder, tenant, &signed_in, *user.id())?;
    let link = set_up(seeder, &setup.setter, setup.proof).await?;
    Ok(Seed::Made(Some(link)))
}

/// Whether `user` has an authenticator app set up already.
async fn has_authenticator(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    user: UserId,
) -> Result<bool, DemoError> {
    let enrolled = seeder
        .adapters
        .mfa_enrollment_store
        .find_by_user(&tenant.scoped(), &user)
        .await?;
    Ok(enrolled.is_some_and(|enrollment| enrollment.is_active()))
}

/// Who sets the app up, and what lets them.
struct FactorSetup {
    /// The approver, signing in or signed in.
    setter: FactorSetter,
    /// What lets them set it up now.
    proof: SetupProof,
}

/// How the approver `user`, signed in through `signed_in`, sets up an
/// app: through the sign-in that owes one, or signed in, with their
/// password typed again.
///
/// # Errors
///
/// [`DemoError::SignIn`] when the sign-in asks for a factor first, and
/// [`DemoError::Refused`] when the signed-in call cannot be made.
fn setup_for(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    signed_in: &TenantLoginSuccess,
    user: UserId,
) -> Result<FactorSetup, DemoError> {
    match signed_in.second_factor {
        SecondFactor::Enrol => Ok(FactorSetup {
            setter: FactorSetter::SigningIn(PendingSignIn {
                tenant: tenant.scoped(),
                session_id: signed_in.session_id,
                user_id: user,
            }),
            proof: SetupProof::OwedBySignIn,
        }),
        SecondFactor::NotOwed => Ok(FactorSetup {
            setter: FactorSetter::SignedIn(Box::new(signed_in_caller(
                seeder, tenant, signed_in, user,
            )?)),
            proof: SetupProof::Reentered(ReenteredProof::Password {
                password: Secret::new(catalog::PASSWORD),
                code: None,
            }),
        }),
        SecondFactor::Verify | SecondFactor::ConfirmByEmail | SecondFactor::ConfirmThenEnrol => {
            Err(DemoError::SignIn(
                "of the approver asks for a factor before one can be set up",
            ))
        }
    }
}

/// The approver, signed in through `signed_in`, as their calls in `tenant`
/// carry them.
fn signed_in_caller(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    signed_in: &TenantLoginSuccess,
    user: UserId,
) -> Result<CallerContext, DemoError> {
    CallerContext::new(
        CallerIdentity::TenantUser(user),
        Credential::TenantSession(signed_in.session_id),
        seeder.organization.id,
        tenant.id,
        seeder.organization.limits.clone(),
    )
    .map_err(|cause| DemoError::Refused {
        what: "the approver's call",
        cause,
    })
}

/// The approver's password sign-in to `tenant`, which opened a session.
async fn sign_in(
    seeder: &Seeder<'_>,
    tenant: &DemoTenant,
    email: Email,
) -> Result<TenantLoginSuccess, DemoError> {
    let request = TenantLoginRequest {
        tenant: LoginTenant::Named {
            org_slug: seeder.organization.slug.clone(),
            tenant_slug: tenant.slug.clone(),
        },
        attempt: LoginAttempt {
            email,
            password: Secret::new(catalog::PASSWORD),
            device_secret: None,
            challenge: None,
            origin: ClientOrigin {
                ip_address: Fact::Unknown,
                user_agent: Some(seeder.user_agent.clone()),
            },
        },
    };
    let auditor = RequestAuditor::system(seeder.adapters.event_dispatcher.clone());
    let login = seeder.state.authentication.password.tenant_login.as_ref();
    let outcome = seeder
        .kept(
            "the approver's sign-in",
            login.execute(&(), &auditor, request),
        )
        .await?;
    let TenantLoginOutcome::SignedIn(success) = outcome else {
        return Err(DemoError::SignIn("of the approver asks for a new password"));
    };
    Ok(success)
}

/// Sets up `setter`'s authenticator app on `proof`, confirmed with the code
/// it shows now, and answers its link.
async fn set_up(
    seeder: &Seeder<'_>,
    setter: &FactorSetter,
    proof: SetupProof,
) -> Result<OtpauthUrl, DemoError> {
    let mfa = &seeder.state.authentication.mfa;
    let auditor = RequestAuditor::system(seeder.adapters.event_dispatcher.clone());
    let started = seeder
        .kept(
            "the approver's authenticator app",
            mfa.begin.execute(setter, &auditor, proof),
        )
        .await?;
    let code = TotpMfaVerifier
        .shown_code(&started.otpauth_uri, clock::now())
        .map_err(DemoError::Authenticator)?;
    let request = ConfirmRequest {
        code: code.expose().to_owned(),
    };
    seeder
        .kept(
            "the approver's authenticator app",
            mfa.confirm.execute(setter, &auditor, request),
        )
        .await?;
    Ok(started.otpauth_uri)
}
