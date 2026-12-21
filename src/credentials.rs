//! The one gateway for checking a password or a second factor.
//!
//! Every page and API that takes a credential asks here and gets a verdict:
//! nobody else reads a hash or a secret, and nobody else decides what counts
//! toward lockout. The rule, in one place:
//!
//! | password | code  | counts |
//! |----------|-------|--------|
//! | wrong    | wrong | no: someone holding neither must not lock the account |
//! | right    | wrong | yes    |
//! | wrong    | right | yes    |
//! | right    | right | clears the count |
//!
//! That needs both to be seen before anything is said, so a sign-in page under
//! enforced MFA shows the code page after a wrong password too
//! ([`PasswordCheck::AskCodeAnyway`]). Elsewhere a wrong password counts at once:
//! an account may have no authenticator, and a code page would say which have one.
//!
//! What this does not do is answer: the caller records the verdict in the audit
//! log and replies, and the reply is held to a floor where it leaves
//! (`routes::floor`).

use crate::access;
use crate::apps::ServicePrincipal;
use crate::db::DbPool;
use crate::mfa::{self, Factor};
use crate::tenant::Tenant;
use crate::users::{self, Attempt, AuthResult, AuthTrace, User};

/// Where a password is typed, which decides whose accounts it may name and
/// whether MFA is enforced.
#[derive(Clone, Copy)]
pub enum Place<'a> {
    /// An application of this tenant, which may accept other tenants' accounts.
    App(&'a Tenant, Option<&'a ServicePrincipal>),
    Console(&'a Tenant),
    MyAccount(&'a Tenant),
}

impl<'a> Place<'a> {
    fn tenant(self) -> &'a Tenant {
        match self {
            Self::App(t, _) | Self::Console(t) | Self::MyAccount(t) => t,
        }
    }

    /// The same place, for [`mfa::step`]; `None` for an application that has no
    /// service principal here, which nobody can sign in to.
    fn for_mfa(self) -> Option<mfa::At<'a>> {
        match self {
            Self::App(_, sp) => sp.map(mfa::At::App),
            Self::Console(_) => Some(mfa::At::Console),
            Self::MyAccount(_) => Some(mfa::At::MyAccount),
        }
    }
}

/// What a password alone comes to.
pub enum PasswordCheck {
    /// Right. The lockout count is untouched: [`verify_code`] settles it, or
    /// [`password_was_enough`] where no code is asked.
    Right(User),
    /// Wrong, and nothing counted: show the code page a right password would
    /// have led to ([`mfa::begin_unverified`]), so that the answer does not say
    /// which was wrong. `None` for a name that names no account.
    AskCodeAnyway(Option<User>),
    /// Refused, and counted if that applies. Never [`AuthResult::Ok`].
    Refused(AuthResult, AuthTrace),
}

/// Check the password of a sign-in that may ask for a code next.
pub async fn verify_password(pool: &DbPool, at: Place<'_>, upn: &str, password: &str) -> anyhow::Result<PasswordCheck> {
    let (result, mut trace) = match at {
        Place::App(tenant, sp) => access::authenticate_deferred(pool, tenant, sp, upn, password).await?,
        Place::Console(tenant) | Place::MyAccount(tenant) => {
            users::authenticate_deferred(pool, tenant, upn, password).await?
        }
    };
    match result {
        AuthResult::Ok(user) => return Ok(PasswordCheck::Right(user)),
        AuthResult::InvalidCredentials => {}
        AuthResult::Locked | AuthResult::Disabled => return Ok(PasswordCheck::Refused(result, trace)),
    }
    let Some(user_id) = trace.user_id.clone() else {
        // Nearly every account of such a tenant has an authenticator, so an
        // unknown name gets the page they get.
        return Ok(if at.tenant().settings.enforces_mfa() {
            PasswordCheck::AskCodeAnyway(None)
        } else {
            PasswordCheck::Refused(result, trace)
        });
    };
    if let Some(user) = code_would_be_asked(pool, at, &user_id).await? {
        return Ok(PasswordCheck::AskCodeAnyway(Some(user)));
    }
    trace.lockout_triggered = users::settle_attempt(pool, &user_id, Attempt::Failed).await?;
    Ok(PasswordCheck::Refused(result, trace))
}

/// The account, where MFA is enforced for this sign-in and it has an
/// authenticator: a right password would lead to the code page. (A remembered
/// browser never skips the code under Enforced.)
async fn code_would_be_asked(pool: &DbPool, at: Place<'_>, user_id: &str) -> anyhow::Result<Option<User>> {
    let Some(place) = at.for_mfa() else {
        return Ok(None);
    };
    let Some(user) = users::find_by_id(pool, user_id).await? else {
        return Ok(None);
    };
    let Some(home) = access::home_of(pool, &user).await? else {
        return Ok(None);
    };
    let enforced = home.settings.enforces_mfa() || at.tenant().settings.enforces_mfa();
    let asked = enforced && mfa::step(pool, &home, &user.id, place).await? == mfa::Step::Verify;
    Ok(asked.then_some(user))
}

/// The password was right and this sign-in asks for no code: the count is
/// cleared.
pub async fn password_was_enough(pool: &DbPool, user_id: &str) -> anyhow::Result<()> {
    users::settle_attempt(pool, user_id, Attempt::Succeeded).await?;
    Ok(())
}

/// Check a password where no code can follow (the password grant, and changing
/// one's own password): it counts, or clears the count, at once.
pub async fn verify_password_only(
    pool: &DbPool,
    tenant: &Tenant,
    sp: Option<&ServicePrincipal>,
    upn: &str,
    password: &str,
) -> anyhow::Result<(AuthResult, AuthTrace)> {
    access::authenticate(pool, tenant, sp, upn, password).await
}

/// What a code posted on a code page comes to, given the password before it.
/// `locked`: this attempt locked the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCheck {
    /// Both right: the count is cleared.
    Right(Factor),
    /// The password was right, the code is not. Counted.
    WrongCode { locked: bool },
    /// The code is right, the password was not. Counted; never a sign-in.
    WrongPassword { locked: bool },
    /// Neither. Not counted; answered as a wrong code is.
    BothWrong,
    /// The account is locked: the code was not looked at.
    Locked,
}

/// Check the code of a pending second step. A lockout holds here as well as at
/// the password, or code pages opened before it would be free guesses after it.
pub async fn verify_code(pool: &DbPool, pending: &mfa::Pending, typed: &str) -> anyhow::Result<CodeCheck> {
    // Empty for a name that named no account.
    let user_id = pending.user_id.as_str();
    if user_id.is_empty() {
        return Ok(CodeCheck::BothWrong);
    }
    if users::is_locked(pool, user_id).await? {
        return Ok(CodeCheck::Locked);
    }
    let factor = mfa::check(pool, user_id, typed).await?;
    Ok(match (pending.password_right, factor) {
        (true, Some(factor)) => {
            users::settle_attempt(pool, user_id, Attempt::Succeeded).await?;
            CodeCheck::Right(factor)
        }
        (true, None) => CodeCheck::WrongCode {
            locked: users::settle_attempt(pool, user_id, Attempt::Failed).await?,
        },
        (false, Some(_)) => CodeCheck::WrongPassword {
            locked: users::settle_attempt(pool, user_id, Attempt::Failed).await?,
        },
        (false, None) => CodeCheck::BothWrong,
    })
}

/// What a password and an authenticator code sent together come to.
pub enum BothCheck {
    /// Both right: the count is cleared.
    Right(User),
    /// Counted.
    WrongCode { user: User, locked: bool },
    /// Counted; the trace says whether that locked the account.
    WrongPassword(AuthTrace),
    /// Not counted.
    BothWrong { user_id: String },
    /// Unknown, locked or disabled. Never [`AuthResult::Ok`].
    Refused(AuthResult, AuthTrace),
}

/// Check a password and an authenticator code sent together. Both are checked
/// whatever the other was; a right code is spent even with a wrong password, so
/// a code someone has seen buys one guess at the password, not many. A recovery
/// code is refused.
pub async fn verify_password_and_code(
    pool: &DbPool,
    tenant: &Tenant,
    upn: &str,
    password: &str,
    code: &str,
) -> anyhow::Result<BothCheck> {
    let (result, mut trace) = users::authenticate_deferred(pool, tenant, upn, password).await?;
    let (user_id, password_right) = match (result, trace.user_id.clone()) {
        (AuthResult::Ok(user), _) => (user.id.clone(), Some(user)),
        (AuthResult::InvalidCredentials, Some(id)) => (id, None),
        (refused, _) => return Ok(BothCheck::Refused(refused, trace)),
    };
    let code_right = mfa::check_authenticator_code(pool, &user_id, code).await?;
    Ok(match (password_right, code_right) {
        (Some(user), true) => {
            users::settle_attempt(pool, &user_id, Attempt::Succeeded).await?;
            BothCheck::Right(user)
        }
        (Some(user), false) => BothCheck::WrongCode {
            user,
            locked: users::settle_attempt(pool, &user_id, Attempt::Failed).await?,
        },
        (None, true) => {
            trace.lockout_triggered = users::settle_attempt(pool, &user_id, Attempt::Failed).await?;
            BothCheck::WrongPassword(trace)
        }
        (None, false) => BothCheck::BothWrong { user_id },
    })
}

/// Which second factors confirm a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accept {
    AnyFactor,
    /// Not a recovery code: for whoever still has the authenticator.
    AuthenticatorOnly,
}

/// What a signed-in user's confirming code comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    Right,
    /// Counted. `locked`: this one locked the account.
    Wrong {
        locked: bool,
    },
    Locked,
}

/// A signed-in user confirming a change with a code. A wrong one counts, and a
/// locked account is refused, so a stolen session is no place to guess.
pub async fn confirm_with_code(
    pool: &DbPool,
    user_id: &str,
    typed: &str,
    accept: Accept,
) -> anyhow::Result<Confirmation> {
    if users::is_locked(pool, user_id).await? {
        return Ok(Confirmation::Locked);
    }
    let right = match accept {
        Accept::AnyFactor => mfa::check(pool, user_id, typed).await?.is_some(),
        Accept::AuthenticatorOnly => mfa::check_authenticator_code(pool, user_id, typed).await?,
    };
    Ok(if right {
        Confirmation::Right
    } else {
        Confirmation::Wrong {
            locked: users::settle_attempt(pool, user_id, Attempt::Failed).await?,
        }
    })
}
