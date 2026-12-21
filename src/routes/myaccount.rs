//! My Account: the user's own page, at `/{tenant}/myaccount`.
//!
//! What a user may do for themselves (2026-10-03): see their profile (only an
//! administrator changes it), change their password knowing the current one,
//! set up an authenticator, replace it after confirming with a code from it or a
//! recovery code, get new recovery codes after confirming with an authenticator
//! code, and sign out everywhere. Forgetting a password is not handled here: that
//! needs mail, which this server does not send.
//!
//! Sign-in is the tenant's own browser session, so a user already signed in to an
//! application is signed in here too, and the same steps apply: a second factor
//! for whoever has one or needs one, and a new password where one must be chosen.
//! The page is script-free like every other.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, header};
use axum::response::Response;
use serde_json::json;

use super::audit::{self, Actor, Channel, Event, SignInReason};
use crate::AppState;
use crate::admin::routes::Settled;
use crate::claims::Amr;
use crate::credentials::{self, Accept, CodeCheck, Confirmation, PasswordCheck, Place};
use crate::error::AadError;
use crate::html::{self, AccountOp, AccountTab, LoginOp};
use crate::mfa::{self, Purpose};
use crate::session::{self, CSRF_COOKIE, KeepSignedIn, SESSION_COOKIE};
use crate::tenant::{self, Tenant};
use crate::txn::{
    self,
    ops::self_service::{ReplaceRecoveryCodes, SignOutEverywhere},
};
use crate::users::{self, AuthResult, AuthTrace, User};
use crate::util::ct_eq;

type Params = HashMap<String, String>;

/// What a second-step form's `request` field says when the step was started from
/// this page by a signed-in user, rather than as part of signing in.
const VOLUNTARY: &str = "voluntary";
const EXPIRED: &str = "That sign-in has expired or had too many wrong codes. Please sign in again.";
const WRONG_CODE: &str = "That code didn't work. Check the time on your phone, wait for a new code and try again.";
const LOCKED: &str = "Your account is temporarily locked. Try again later. (AADSTS50053)";

fn url(st: &AppState, tenant: &Tenant) -> String {
    st.public_url.tenant_url(&tenant.id, "myaccount")
}

fn get<'a>(form: &'a Params, name: &str) -> &'a str {
    form.get(name).map(String::as_str).unwrap_or_default()
}

fn fail(tenant: &Tenant, e: anyhow::Error) -> Response {
    html::sign_in_error(Some(&tenant.name), &AadError::from(e))
}

/// The signed-in user of this browser in this tenant, with the methods their
/// session was signed in with.
async fn current(st: &AppState, tenant: &Tenant, headers: &HeaderMap) -> Option<(User, Vec<String>, KeepSignedIn)> {
    let s = session::find(&st.pool, headers, &tenant.id).await.ok()??;
    let user = users::find(&st.pool, &tenant.id, &s.user_id).await.ok()??;
    user.enabled.then_some((user, s.amr, s.keep))
}

/// A session from an application may still need to complete My Account MFA.
async fn required_step(st: &AppState, tenant: &Tenant, user: &User, amr: &[String]) -> anyhow::Result<Option<Purpose>> {
    if amr.iter().any(|method| method == Amr::Mfa.as_str()) {
        return Ok(None);
    }
    Ok(step_purpose(
        mfa::step(&st.pool, tenant, &user.id, mfa::At::MyAccount).await?,
    ))
}

fn with_csrf(mut resp: Response, st: &AppState, csrf: &str) -> Response {
    resp.headers_mut().append(
        header::SET_COOKIE,
        session::set_cookie(&st.public_url, CSRF_COOKIE, csrf, 3600),
    );
    resp
}

fn login_page(st: &AppState, tenant: &Tenant, upn: &str, error: Option<&str>) -> Response {
    let csrf = session::new_token();
    let resp = html::login(&html::LoginForm {
        tenant_name: Some(&tenant.name),
        client_name: "My account",
        action: &url(st, tenant),
        csrf: &csrf,
        request: "",
        upn,
        error,
        offer_keep_signed_in: tenant.settings.allow_keep_signed_in,
        // The answer stays on this server.
        redirect_uri: None,
    });
    with_csrf(resp, st, &csrf)
}

struct Shown<'a> {
    tab: AccountTab,
    notice: Option<&'a str>,
    error: Option<&'a str>,
    new_codes: Option<&'a [String]>,
}

/// A tab with nothing to report.
const fn plain(tab: AccountTab) -> Shown<'static> {
    Shown {
        tab,
        notice: None,
        error: None,
        new_codes: None,
    }
}

async fn dashboard(st: &AppState, tenant: &Tenant, user: &User, shown: Shown<'_>) -> Response {
    let csrf = session::new_token();
    let since = mfa::enrolled_at(&st.pool, &user.id)
        .await
        .unwrap_or(None)
        .map(crate::admin::view::ts);
    let left = mfa::recovery_codes_left(&st.pool, &user.id).await.unwrap_or(0);
    let required = mfa::required(&st.pool, tenant, &user.id, mfa::At::MyAccount)
        .await
        .unwrap_or(false);
    let apps = crate::saml::gallery(&st.pool, &tenant.id, &user.id)
        .await
        .unwrap_or_default();
    let resp = html::my_account(&html::MyAccount {
        tenant_name: &tenant.name,
        action: &url(st, tenant),
        csrf: &csrf,
        upn: &user.upn,
        display_name: user.display_name.as_deref(),
        given_name: user.given_name.as_deref(),
        family_name: user.family_name.as_deref(),
        email: user.email.as_deref(),
        mfa_since: since.as_deref(),
        recovery_codes_left: left,
        mfa_required: required,
        notice: shown.notice,
        error: shown.error,
        new_codes: shown.new_codes,
        apps: &apps,
        tab: shown.tab,
    });
    with_csrf(resp, st, &csrf)
}

/// A second-step page (code, authenticator set-up, new password) for this page.
#[allow(clippy::too_many_arguments)]
fn step_page(
    st: &AppState,
    tenant: &Tenant,
    upn: &str,
    purpose: Purpose,
    ticket: &str,
    secret: Option<&str>,
    voluntary: bool,
    error: Option<&str>,
) -> Response {
    let csrf = session::new_token();
    let hidden = format!(
        r#"<input type="hidden" name="csrf" value="{}"><input type="hidden" name="request" value="{}">"#,
        html::escape(&csrf),
        if voluntary { VOLUNTARY } else { "" }
    );
    let action = url(st, tenant);
    let resp = match (purpose, secret) {
        (Purpose::Enroll, Some(secret)) => html::mfa_enroll(&html::MfaEnroll {
            tenant_name: &tenant.name,
            upn,
            action: &action,
            hidden: &hidden,
            op_field: "op",
            op: LoginOp::MfaEnroll.as_str(),
            ticket,
            qr_svg: &mfa::qr_svg(&mfa::otpauth_uri(secret, &tenant.name, upn)),
            secret,
            issuer: &tenant.name,
            error,
            // The answer stays on this server.
            redirect_uri: None,
        }),
        (Purpose::ChangePassword | Purpose::ChangePasswordAfterMfa, _) => {
            html::change_password(&html::ChangePassword {
                tenant_name: &tenant.name,
                upn,
                action: &action,
                hidden: &hidden,
                op_field: "op",
                op: LoginOp::ChangePassword.as_str(),
                ticket,
                error,
                // The answer stays on this server.
                redirect_uri: None,
            })
        }
        _ => html::mfa_verify(&html::MfaVerify {
            tenant_name: &tenant.name,
            upn,
            action: &action,
            hidden: &hidden,
            op_field: "op",
            op: LoginOp::MfaVerify.as_str(),
            ticket,
            error,
            // At sign-in only: a code asked for on the page itself is not a sign-in.
            offer_remember_device: !voluntary && tenant.settings.remembers_mfa(),
            // The answer stays on this server.
            redirect_uri: None,
        }),
    };
    with_csrf(resp, st, &csrf)
}

/// Start a pending step for this user and show its page.
async fn start(
    st: &AppState,
    tenant: &Tenant,
    user: &User,
    purpose: Purpose,
    voluntary: bool,
    keep: KeepSignedIn,
) -> Response {
    match mfa::begin(&st.pool, &tenant.id, &user.id, purpose, keep, None).await {
        Ok(ticket) => {
            let secret = match purpose {
                Purpose::Enroll => mfa::pending(&st.pool, &ticket, &tenant.id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|p| p.enroll_secret),
                _ => None,
            };
            step_page(
                st,
                tenant,
                &user.upn,
                purpose,
                &ticket,
                secret.as_deref(),
                voluntary,
                None,
            )
        }
        Err(e) => fail(tenant, e),
    }
}

fn step_purpose(step: mfa::Step) -> Option<Purpose> {
    match step {
        mfa::Step::Done => None,
        mfa::Step::Verify => Some(Purpose::Verify),
        mfa::Step::Enroll => Some(Purpose::Enroll),
    }
}

/// The steps after the password: a new password if one must be chosen, then the
/// session, and back to the page.
async fn finish(
    st: &AppState,
    tenant: &Tenant,
    headers: &HeaderMap,
    user: &User,
    after_mfa: bool,
    keep: KeepSignedIn,
) -> Response {
    match users::must_change_password(&st.pool, &user.id).await {
        Ok(true) => return start(st, tenant, user, Purpose::change_password(after_mfa), false, keep).await,
        Ok(false) => {}
        Err(e) => return fail(tenant, e),
    }
    let amr: Vec<&str> = if after_mfa {
        vec![Amr::Pwd.as_str(), Amr::Mfa.as_str()]
    } else {
        vec![Amr::Pwd.as_str()]
    };
    signed_in(st, tenant, headers, user, &amr, keep, plain(AccountTab::Apps)).await
}

/// Make (or remake) this browser's session and show the page.
async fn signed_in(
    st: &AppState,
    tenant: &Tenant,
    headers: &HeaderMap,
    user: &User,
    amr: &[&str],
    keep: KeepSignedIn,
    shown: Shown<'_>,
) -> Response {
    let session::Created { cookie, max_age } =
        match session::create(&st.pool, headers, tenant, &user.id, amr, keep).await {
            Ok(c) => c,
            Err(e) => return fail(tenant, e),
        };
    audit::record(
        st,
        &tenant.id,
        Actor::Id(&user.id),
        Event::SignIn,
        Some(&user.id),
        json!({ "via": Channel::MyAccount.as_str(), "keepSignedIn": keep.is_kept() }),
    )
    .await;
    let mut resp = dashboard(st, tenant, user, shown).await;
    resp.headers_mut().append(
        header::SET_COOKIE,
        session::set_cookie(&st.public_url, SESSION_COOKIE, &cookie, max_age),
    );
    resp
}

/// `GET /{tenant}/myaccount`: My apps.
pub async fn page(State(st): State<AppState>, Path(tenant_key): Path<String>, headers: HeaderMap) -> Response {
    show(&st, &tenant_key, AccountTab::Apps, &headers).await
}

/// `GET /{tenant}/myaccount/{tab}`
pub async fn tab_page(
    State(st): State<AppState>,
    Path((tenant_key, tab)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    match AccountTab::parse(&tab) {
        Some(tab) => show(&st, &tenant_key, tab, &headers).await,
        None => html::error(None, "That account page is not valid."),
    }
}

/// Who may load a response as a subresource (Fetch's CORP header).
const CROSS_ORIGIN_RESOURCE_POLICY: header::HeaderName =
    header::HeaderName::from_static("cross-origin-resource-policy");

/// `GET /{tenant}/myaccount/apps/{app}/logo`: the uploaded logo of an
/// application in the signed-in user's own My apps, and nothing else. Served
/// as the image type it was checked to be, never sniffed, and sandboxed.
pub async fn logo(
    State(st): State<AppState>,
    Path((tenant_key, app_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    use axum::http::{HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    // `same-origin`: another site's page cannot load the image, so it cannot
    // learn from whether one loads which applications this user has.
    let cache = || {
        [
            (header::CACHE_CONTROL, "private, no-store"),
            (CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"),
        ]
    };
    let not_found = || (StatusCode::NOT_FOUND, cache()).into_response();
    let Ok(Some(tenant)) = tenant::resolve(&st.pool, &tenant_key).await else {
        return not_found();
    };
    let Some((user, amr, _)) = current(&st, &tenant, &headers).await else {
        return not_found();
    };
    if !matches!(required_step(&st, &tenant, &user, &amr).await, Ok(None)) {
        return not_found();
    }
    let listed = crate::saml::gallery(&st.pool, &tenant.id, &user.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .any(|a| a.app_id == app_id);
    if !listed {
        return not_found();
    }
    let Ok(Some(app)) = crate::apps::find(&st.pool, &app_id).await else {
        return not_found();
    };
    let Ok(Some(image)) = crate::logos::image(&st.pool, &app.id).await else {
        return not_found();
    };
    let mut resp = (StatusCode::OK, cache(), image.bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(image.kind.content_type()),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp
}

async fn show(st: &AppState, tenant_key: &str, tab: AccountTab, headers: &HeaderMap) -> Response {
    let Ok(Some(tenant)) = tenant::resolve(&st.pool, tenant_key).await else {
        return html::error(None, "That account page is not valid.");
    };
    let Some((user, amr, keep)) = current(st, &tenant, headers).await else {
        return login_page(st, &tenant, "", None);
    };
    match required_step(st, &tenant, &user, &amr).await {
        Ok(Some(purpose)) => return start(st, &tenant, &user, purpose, false, keep).await,
        Ok(None) => {}
        Err(e) => return fail(&tenant, e),
    }
    dashboard(st, &tenant, &user, plain(tab)).await
}

/// `POST /{tenant}/myaccount`: signing in, its further steps, and every action.
pub async fn post(
    State(st): State<AppState>,
    Path(tenant_key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form: Params = url::form_urlencoded::parse(&body).into_owned().collect();
    let Ok(Some(tenant)) = tenant::resolve(&st.pool, &tenant_key).await else {
        return html::error(None, "That account page is not valid.");
    };
    let csrf_ok = match (session::cookie(&headers, CSRF_COOKIE), form.get("csrf")) {
        (Some(c), Some(f)) => ct_eq(&c, f),
        _ => false,
    };
    if !csrf_ok {
        return login_page(&st, &tenant, "", Some("Your session expired. Please sign in again."));
    }
    let op = get(&form, "op");
    if let Some(account_op) = AccountOp::parse(op) {
        let Some((user, amr, keep)) = current(&st, &tenant, &headers).await else {
            return login_page(&st, &tenant, "", None);
        };
        return action(&st, &tenant, &headers, &form, &user, &amr, keep, account_op).await;
    }
    match LoginOp::parse(op) {
        Some(op @ (LoginOp::MfaVerify | LoginOp::MfaEnroll | LoginOp::ChangePassword)) => {
            pending_step(&st, &tenant, &headers, &form, op).await
        }
        _ => password(&st, &tenant, &headers, &form).await,
    }
}

/// The sign-in form: the password, then whatever comes after it.
///
/// A right password that will be asked for a code settles nothing yet: the code
/// does, as at an application's sign-in (decision 55), and where MFA is enforced
/// a wrong password leads to the code page too ([`crate::credentials`]).
async fn password(st: &AppState, tenant: &Tenant, headers: &HeaderMap, form: &Params) -> Response {
    let upn = get(form, "upn").trim();
    let keep = KeepSignedIn::chosen(tenant, html::ticked(form, html::KEEP_SIGNED_IN));
    let checked =
        match credentials::verify_password(&st.pool, Place::MyAccount(tenant), upn, get(form, "password")).await {
            Ok(c) => c,
            Err(e) => return fail(tenant, e),
        };
    let user = match checked {
        PasswordCheck::Right(user) => user,
        PasswordCheck::AskCodeAnyway(user) => {
            if user.is_none() {
                let (wrong, trace) = (AuthResult::InvalidCredentials, AuthTrace::default());
                audit::sign_in_failure(st, &tenant.id, upn, &wrong, &trace, Channel::MyAccount, "").await;
                if let Some(hint) = tenant::not_ours_hint(&st.pool, tenant, upn, false).await {
                    return login_page(st, tenant, upn, Some(&hint));
                }
            }
            let shown = user.as_ref().map_or(upn, |u| u.upn.as_str());
            let user_id = user.as_ref().map(|u| u.id.as_str());
            return match mfa::begin_unverified(&st.pool, &tenant.id, user_id, keep, None).await {
                Ok(ticket) => step_page(st, tenant, shown, Purpose::Verify, &ticket, None, false, None),
                Err(e) => fail(tenant, e),
            };
        }
        PasswordCheck::Refused(outcome, trace) => {
            audit::sign_in_failure(st, &tenant.id, upn, &outcome, &trace, Channel::MyAccount, "").await;
            let hint;
            let message = match outcome {
                AuthResult::Locked => ACCOUNT_LOCKED,
                AuthResult::Disabled => "Your account has been disabled. (AADSTS50057)",
                AuthResult::Ok(_) | AuthResult::InvalidCredentials => {
                    hint = tenant::not_ours_hint(&st.pool, tenant, upn, false).await;
                    hint.as_deref().unwrap_or(BAD_CREDENTIALS)
                }
            };
            return login_page(st, tenant, upn, Some(message));
        }
    };
    let step = match mfa::step(&st.pool, tenant, &user.id, mfa::At::MyAccount).await {
        Ok(step) => step,
        Err(e) => return fail(tenant, e),
    };
    // A code is skipped on a browser remembered for it; setting an
    // authenticator up never is. My Account carries no prompt or max_age.
    let remembered = step == mfa::Step::Verify
        && super::authorize::device_remembered(st, headers, &user, tenant, tenant, mfa::Freshness::default()).await;
    // A code comes next: the counter waits for it.
    if step == mfa::Step::Verify && !remembered {
        return start(st, tenant, &user, Purpose::Verify, false, keep).await;
    }
    // The password is all this sign-in asks: it settles the count now.
    if let Err(e) = credentials::password_was_enough(&st.pool, &user.id).await {
        return fail(tenant, e);
    }
    if remembered {
        super::authorize::audit_remembered(st, &tenant.id, &user, Channel::MyAccount).await;
        return finish(st, tenant, headers, &user, true, keep).await;
    }
    match step_purpose(step) {
        Some(purpose) => start(st, tenant, &user, purpose, false, keep).await,
        None => finish(st, tenant, headers, &user, false, keep).await,
    }
}

const BAD_CREDENTIALS: &str = "Your account or password is incorrect. (AADSTS50126)";
const ACCOUNT_LOCKED: &str = "Your account is temporarily locked. Try again later. (AADSTS50053)";

async fn code_refused(st: &AppState, tenant: &Tenant, user: &User, reason: SignInReason, locked: bool) {
    audit::known_sign_in_failure(
        st,
        &tenant.id,
        &user.id,
        &user.upn,
        reason,
        Channel::MyAccount,
        Some(""),
        locked,
    )
    .await;
}

/// A code posted while the account is locked: it was not looked at.
async fn locked_page(st: &AppState, tenant: &Tenant, ticket: &str, user: &User) -> Response {
    let _ = mfa::finish(&st.pool, ticket).await;
    code_refused(st, tenant, user, SignInReason::Locked, false).await;
    login_page(st, tenant, &user.upn, Some(ACCOUNT_LOCKED))
}

/// A code posted on a page shown after a wrong password: never a sign-in, and a
/// wrong code is answered exactly as on a right password's page.
async fn unverified_step(
    st: &AppState,
    tenant: &Tenant,
    ticket: &str,
    waiting: &mfa::Pending,
    typed: &str,
) -> Response {
    // By id, whatever its tenant: the ticket may come from an application's page,
    // which takes other tenants' accounts, and what counts is always recorded.
    let user = match users::find_by_id(&st.pool, &waiting.user_id).await {
        Ok(u) => u,
        Err(e) => return fail(tenant, e),
    };
    let check = match credentials::verify_code(&st.pool, waiting, typed).await {
        Ok(c) => c,
        Err(e) => return fail(tenant, e),
    };
    if let Some(u) = &user {
        match check {
            CodeCheck::Locked => return locked_page(st, tenant, ticket, u).await,
            CodeCheck::WrongPassword { locked } => {
                let _ = mfa::finish(&st.pool, ticket).await;
                code_refused(st, tenant, u, SignInReason::BadPassword, locked).await;
                return login_page(st, tenant, &u.upn, Some(BAD_CREDENTIALS));
            }
            _ => code_refused(st, tenant, u, SignInReason::BadPasswordAndCode, false).await,
        }
    }
    let upn = user.as_ref().map_or("", |u| u.upn.as_str());
    match mfa::failed_attempt(&st.pool, ticket).await {
        Ok(true) => step_page(st, tenant, upn, Purpose::Verify, ticket, None, false, Some(WRONG_CODE)),
        _ => login_page(st, tenant, "", Some(EXPIRED)),
    }
}

/// A posted code, authenticator set-up or new password.
async fn pending_step(st: &AppState, tenant: &Tenant, headers: &HeaderMap, form: &Params, op: LoginOp) -> Response {
    let ticket = get(form, html::MFA_TICKET);
    let typed = get(form, html::MFA_CODE);
    let voluntary = get(form, "request") == VOLUNTARY;
    // This page shows the code page after a wrong password too, so it reads such
    // a ticket; the check below comes before anything else.
    let Ok(Some(waiting)) = mfa::pending_either(&st.pool, ticket, &tenant.id).await else {
        return login_page(st, tenant, "", Some(EXPIRED));
    };
    // A code page after a wrong password: never a sign-in, whatever is posted.
    if !waiting.password_right {
        if waiting.purpose != Purpose::Verify || op != LoginOp::MfaVerify {
            return login_page(st, tenant, "", Some(EXPIRED));
        }
        return unverified_step(st, tenant, ticket, &waiting, typed).await;
    }
    let user = match users::find(&st.pool, &tenant.id, &waiting.user_id).await {
        Ok(Some(u)) if u.enabled => u,
        _ => return login_page(st, tenant, "", Some(EXPIRED)),
    };
    // A step started from the page belongs to whoever is signed in on it.
    let signed_in_here = current(st, tenant, headers).await;
    if voluntary && signed_in_here.as_ref().is_none_or(|(u, _, _)| u.id != user.id) {
        return login_page(st, tenant, "", Some(EXPIRED));
    }
    let fits = match op {
        LoginOp::MfaEnroll => waiting.purpose == Purpose::Enroll,
        LoginOp::ChangePassword => matches!(
            waiting.purpose,
            Purpose::ChangePassword | Purpose::ChangePasswordAfterMfa
        ),
        _ => waiting.purpose == Purpose::Verify,
    };
    if !fits {
        return login_page(st, tenant, "", Some(EXPIRED));
    }
    match waiting.purpose {
        // My Account has its own page for setting one up; it never suggests one.
        Purpose::Suggest => login_page(st, tenant, "", Some(EXPIRED)),
        Purpose::Verify => match credentials::verify_code(&st.pool, &waiting, typed).await {
            Ok(CodeCheck::Right(factor)) => {
                let _ = mfa::finish(&st.pool, ticket).await;
                let device = if voluntary {
                    None
                } else {
                    super::authorize::remember_if_asked(st, headers, form, &user, tenant).await
                };
                audit::record(
                    st,
                    &tenant.id,
                    Actor::Id(&user.id),
                    Event::MfaVerified,
                    Some(&user.id),
                    json!({
                        "via": Channel::MyAccount.as_str(),
                        "factor": factor.as_str(),
                        "rememberDevice": device.is_some(),
                    }),
                )
                .await;
                let resp = finish(st, tenant, headers, &user, true, waiting.keep).await;
                super::authorize::with_device_cookie(st, resp, device)
            }
            Ok(CodeCheck::Locked) => locked_page(st, tenant, ticket, &user).await,
            // The password of this step was right, so the code is what is wrong.
            Ok(check) => {
                let locked = matches!(check, CodeCheck::WrongCode { locked: true });
                audit::wrong_code(st, &tenant.id, &user.id, Channel::MyAccount, None, locked).await;
                match mfa::failed_attempt(&st.pool, ticket).await {
                    Ok(true) => step_page(
                        st,
                        tenant,
                        &user.upn,
                        Purpose::Verify,
                        ticket,
                        None,
                        false,
                        Some(WRONG_CODE),
                    ),
                    _ => login_page(st, tenant, "", Some(EXPIRED)),
                }
            }
            Err(e) => fail(tenant, e),
        },
        Purpose::Enroll => {
            let secret = waiting.enroll_secret.unwrap_or_default();
            if !mfa::verify_new(&secret, typed) {
                return match mfa::failed_attempt(&st.pool, ticket).await {
                    Ok(true) => step_page(
                        st,
                        tenant,
                        &user.upn,
                        Purpose::Enroll,
                        ticket,
                        Some(&secret),
                        voluntary,
                        Some(WRONG_CODE),
                    ),
                    _ => login_page(st, tenant, "", Some(EXPIRED)),
                };
            }
            // Set up at sign-in, the transaction also signs them out everywhere.
            let enrolled =
                super::enroll_own_authenticator(st, &tenant.id, &user.id, &secret, Channel::MyAccount, voluntary).await;
            let codes = match super::settle_own(enrolled, &tenant.name) {
                Settled::Done(codes) => codes,
                Settled::Refused(message) => return login_page(st, tenant, "", Some(&message)),
                Settled::Respond(resp) => return resp,
            };
            let _ = mfa::finish(&st.pool, ticket).await;
            if voluntary {
                // Set up from the page: still signed in, now with both methods,
                // and the codes on the page this once.
                let amr = [Amr::Pwd.as_str(), Amr::Mfa.as_str()];
                let shown = Shown {
                    tab: AccountTab::Security,
                    notice: Some(
                        "Your authenticator is set up. You will be asked for a code from it at every sign-in.",
                    ),
                    error: None,
                    new_codes: Some(&codes),
                };
                return signed_in(st, tenant, headers, &user, &amr, waiting.keep, shown).await;
            }
            // Set up at sign-in: signed out, and back in with it.
            let mut resp = html::mfa_enrolled(&tenant.name, &codes, &url(st, tenant));
            resp.headers_mut().append(
                header::SET_COOKIE,
                session::clear_cookie(&st.public_url, SESSION_COOKIE),
            );
            resp
        }
        Purpose::ChangePassword | Purpose::ChangePasswordAfterMfa => {
            let new = get(form, html::NEW_PASSWORD);
            let refused = if new != get(form, html::CONFIRM_PASSWORD) {
                Some("The passwords don't match.".to_string())
            } else {
                let changed = super::change_own_password(st, tenant, &user.id, new, Channel::MyAccount).await;
                match super::settle_own(changed, &tenant.name) {
                    Settled::Done(()) => None,
                    Settled::Refused(message) => Some(message),
                    Settled::Respond(resp) => return resp,
                }
            };
            if let Some(message) = refused {
                return step_page(
                    st,
                    tenant,
                    &user.upn,
                    waiting.purpose,
                    ticket,
                    None,
                    false,
                    Some(&message),
                );
            }
            let _ = mfa::finish(&st.pool, ticket).await;
            let mut amr = vec![Amr::Pwd.as_str()];
            if waiting.purpose == Purpose::ChangePasswordAfterMfa {
                amr.push(Amr::Mfa.as_str());
            }
            signed_in(st, tenant, headers, &user, &amr, waiting.keep, plain(AccountTab::Apps)).await
        }
    }
}

/// One of the page's own actions, by the signed-in user.
#[allow(clippy::too_many_arguments)]
async fn action(
    st: &AppState,
    tenant: &Tenant,
    headers: &HeaderMap,
    form: &Params,
    user: &User,
    amr: &[String],
    keep: KeepSignedIn,
    op: AccountOp,
) -> Response {
    let refuse = |message: &str| {
        let message = message.to_string();
        async move {
            dashboard(
                st,
                tenant,
                user,
                Shown {
                    tab: AccountTab::of(op),
                    notice: None,
                    error: Some(&message),
                    new_codes: None,
                },
            )
            .await
        }
    };
    let typed = get(form, html::MFA_CODE);
    match op {
        // Only an application in this user's own gallery, without a Sign on URL.
        AccountOp::LaunchApp => {
            let chosen = get(form, html::LAUNCH_APP);
            let listed = crate::saml::gallery(&st.pool, &tenant.id, &user.id)
                .await
                .unwrap_or_default()
                .into_iter()
                .find(|a| a.app_id == chosen && a.is_saml && a.sign_on_url.is_none());
            let app = crate::apps::find(&st.pool, chosen).await.ok().flatten();
            let app_tenant = match &listed {
                Some(a) => tenant::resolve(&st.pool, &a.tenant_id).await.ok().flatten(),
                None => None,
            };
            let (Some(app), Some(app_tenant)) = (app, app_tenant) else {
                return refuse("That application is not available to you.").await;
            };
            super::authorize::launch_saml(st, &app_tenant, headers, &app, user).await
        }
        AccountOp::Password => {
            let current_ok = matches!(
                credentials::verify_password_only(&st.pool, tenant, None, &user.upn, get(form, html::CURRENT_PASSWORD))
                    .await,
                Ok((AuthResult::Ok(_), _))
            );
            if !current_ok {
                return refuse("Your current password is not right.").await;
            }
            let new = get(form, html::NEW_PASSWORD);
            if new != get(form, html::CONFIRM_PASSWORD) {
                return refuse("The new passwords don't match.").await;
            }
            let changed = super::change_own_password(st, tenant, &user.id, new, Channel::MyAccount).await;
            match super::settle_own(changed, &tenant.name) {
                Settled::Done(()) => {}
                Settled::Refused(message) => return refuse(&message).await,
                Settled::Respond(resp) => return resp,
            }
            // A new password ends every session; this browser stays signed in.
            let amr: Vec<&str> = amr.iter().map(String::as_str).collect();
            let shown = Shown {
                tab: AccountTab::Security,
                notice: Some("Your password is changed. You have been signed out everywhere else."),
                error: None,
                new_codes: None,
            };
            signed_in(st, tenant, headers, user, &amr, keep, shown).await
        }
        AccountOp::MfaSetup => {
            if mfa::enrolled_at(&st.pool, &user.id).await.unwrap_or(None).is_some() {
                return refuse("You already have an authenticator. To move to a new phone, use New phone below.").await;
            }
            start(st, tenant, user, Purpose::Enroll, true, keep).await
        }
        // Confirmed with a code by someone holding a session: a wrong one counts
        // toward lockout as at sign-in, and a locked account is refused, so the
        // page is no place to guess at a second factor.
        AccountOp::MfaReplace => {
            match credentials::confirm_with_code(&st.pool, &user.id, typed, Accept::AnyFactor).await {
                Ok(Confirmation::Right) => start(st, tenant, user, Purpose::Enroll, true, keep).await,
                Ok(Confirmation::Locked) => refuse(LOCKED).await,
                Ok(Confirmation::Wrong { locked }) => {
                    audit::wrong_code(st, &tenant.id, &user.id, Channel::MyAccount, None, locked).await;
                    refuse("That code didn't work.").await
                }
                Err(e) => fail(tenant, e),
            }
        }
        AccountOp::RecoveryCodes => {
            // An authenticator code, not a recovery code: new codes are for whoever
            // still has the authenticator.
            match credentials::confirm_with_code(&st.pool, &user.id, typed, Accept::AuthenticatorOnly).await {
                Ok(Confirmation::Right) => {}
                Ok(Confirmation::Locked) => return refuse(LOCKED).await,
                Ok(Confirmation::Wrong { locked }) => {
                    audit::wrong_code(st, &tenant.id, &user.id, Channel::MyAccount, None, locked).await;
                    return refuse("That code didn't work. Use the six-digit code from your authenticator.").await;
                }
                Err(e) => return fail(tenant, e),
            }
            let replace = ReplaceRecoveryCodes {
                tenant_id: tenant.id.clone(),
                user_id: user.id.clone(),
                codes: mfa::NewRecoveryCodes::generate(),
            };
            let replaced = txn::run(&st.pool, &super::own(&user.id), &replace).await;
            let codes = match super::settle_own(replaced, &tenant.name) {
                Settled::Done(codes) => codes,
                Settled::Refused(message) => return refuse(&message).await,
                Settled::Respond(resp) => return resp,
            };
            dashboard(
                st,
                tenant,
                user,
                Shown {
                    tab: AccountTab::Security,
                    notice: None,
                    error: None,
                    new_codes: Some(&codes),
                },
            )
            .await
        }
        AccountOp::SignOutEverywhere => {
            let sign_out = SignOutEverywhere {
                tenant_id: tenant.id.clone(),
                user_id: user.id.clone(),
            };
            let ended = txn::run(&st.pool, &super::own(&user.id), &sign_out).await;
            match super::settle_own(ended, &tenant.name) {
                Settled::Done(()) => {}
                Settled::Refused(message) => return refuse(&message).await,
                Settled::Respond(resp) => return resp,
            }
            let mut resp = html::signed_out(Some(&tenant.name));
            let h = resp.headers_mut();
            h.append(
                header::SET_COOKIE,
                session::clear_cookie(&st.public_url, SESSION_COOKIE),
            );
            h.append(header::SET_COOKIE, session::clear_cookie(&st.public_url, CSRF_COOKIE));
            resp
        }
    }
}
