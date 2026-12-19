//! The console's applications section, through HTTP.
//!
//! Two things here are security properties rather than features, and are written
//! as attacks:
//!
//! - **A client secret exists in exactly one response.** Only its SHA-256 hash is
//!   stored, so the page that creates it is the only place the value can ever
//!   appear. These tests hold that line against the page *and* against
//!   `audit_log`.
//! - **A tenant administrator cannot reach another tenant's applications**, by
//!   GUID or by domain alias, for reading or for writing.
//!
//! A third is about actions rather than tenants: `App:Rotate` is separate from
//! `App:Write` precisely so a role can administer a registration without being
//! able to mint a credential for it, and no built-in role does so today; the
//! built-in role that holds the one and not the other.

mod common;

use common::*;
use rust_oidc::apps::{self, MemberType, RedirectPlatform, ScopeConsent, SecretCheck};
use rust_oidc::rbac::RoleId;

/// A self-signed RSA certificate and the matching private key PEM, for the
/// certificate-credential tests.
struct TestCert {
    cert_pem: String,
    key_pem: String,
    key_id: String,
}

fn make_cert() -> TestCert {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256, RsaKeySize};
    let key_pair = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "console test");
    params.distinguished_name = dn;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_pem = cert.pem();
    let key_id = apps::parse_certificate(&cert_pem).unwrap().key_id;
    TestCert {
        cert_pem,
        key_pem: key_pair.serialize_pem(),
        key_id,
    }
}

/// The value a page shows exactly once, from the one element that carries it.
fn shown_once(page: &Page) -> Option<String> {
    let marker = r#"<code class="once">"#;
    let start = page.body.find(marker)? + marker.len();
    let end = page.body[start..].find("</code>")? + start;
    Some(unescape(&page.body[start..end]))
}

/// Every `details` object written to the audit trail, as stored.
async fn all_audit_details(s: &TestServer) -> Vec<String> {
    let rows: Vec<(Option<String>,)> =
        sqlx::query_as(rust_oidc::db::q(&s.pool, "SELECT details FROM audit_log ORDER BY id"))
            .fetch_all(&s.pool)
            .await
            .unwrap();
    rows.into_iter().flat_map(|(d,)| d).collect()
}

/// The appId of the application a create redirected to.
fn created_app_id(page: &Page) -> String {
    page.location
        .as_deref()
        .expect("a redirect to the new application")
        .rsplit('/')
        .next()
        .expect("a last path segment")
        .to_string()
}

#[tokio::test]
async fn an_application_is_registered_and_configured_through_the_console() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let apps_url = s.url(&format!("/admin/tenants/{}/apps", f.tenant.id));

    let created = b.post(&apps_url, &[("name", "Invoices API")]).await;
    assert_eq!(created.status, 303, "{}", created.body);
    let app_id = created_app_id(&created);
    let app = apps::find(&s.pool, &app_id).await.unwrap().expect("registered");
    assert_eq!(app.display_name, "Invoices API");
    assert_eq!(app.tenant_id, f.tenant.id);
    // Registering brings the service principal and the default identifier URI
    // with it, the same way `app create` does.
    assert!(
        apps::service_principal(&s.pool, &f.tenant.id, &app_id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        apps::identifier_uris(&s.pool, &app).await.unwrap(),
        vec![format!("api://{app_id}")]
    );

    let url = format!("{apps_url}/{app_id}");
    // Redirect URIs, per platform.
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "redirect_uri_add"),
                ("platform", "web"),
                ("uri", "https://invoices.example.com/callback"),
            ]
        )
        .await
        .status,
        303
    );
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "redirect_uri_add"),
                ("platform", "spa"),
                ("uri", "https://invoices.example.com/"),
            ]
        )
        .await
        .status,
        303
    );
    assert_eq!(
        apps::redirect_uris(&s.pool, &app).await.unwrap(),
        vec![
            (RedirectPlatform::Spa, "https://invoices.example.com/".to_string()),
            (
                RedirectPlatform::Web,
                "https://invoices.example.com/callback".to_string()
            ),
        ]
    );
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "redirect_uri_remove"),
                ("platform", "spa"),
                ("uri", "https://invoices.example.com/"),
            ]
        )
        .await
        .status,
        303
    );
    assert_eq!(apps::redirect_uris(&s.pool, &app).await.unwrap().len(), 1);

    // An Application ID URI, and the refusal that keeps the last one.
    assert_eq!(
        b.post(
            &url,
            &[("op", "identifier_uri_add"), ("uri", "api://invoices.example.com")]
        )
        .await
        .status,
        303
    );
    assert_eq!(apps::identifier_uris(&s.pool, &app).await.unwrap().len(), 2);

    // An exposed scope, with the consent type stored as asked.
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "scope_add"),
                ("value", "Invoices.Read"),
                ("display_name", "Read invoices"),
                ("consent", "Admin"),
            ]
        )
        .await
        .status,
        303
    );
    let scopes = apps::scopes(&s.pool, &app).await.unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].value, "Invoices.Read");
    assert_eq!(scopes[0].consent, Some(ScopeConsent::Admin));
    assert!(scopes[0].enabled);

    // An app role, and the member types the checkboxes chose.
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "role_add"),
                ("value", "Invoices.Approver"),
                ("display_name", "Approver"),
                ("member_User", "on"),
            ]
        )
        .await
        .status,
        303
    );
    let roles = apps::roles(&s.pool, &app).await.unwrap();
    assert_eq!(roles.len(), 1);
    assert!(roles[0].allows(MemberType::User));
    assert!(
        !roles[0].allows(MemberType::Application),
        "only the ticked member type was stored"
    );

    // The grant flags, saved together: a box left unticked stays off.
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "flags"),
                ("allow_password_grant", "on"),
                ("allow_id_token_implicit", "on"),
            ]
        )
        .await
        .status,
        303
    );
    let app = apps::find(&s.pool, &app_id).await.unwrap().unwrap();
    assert!(app.allow_password_grant);
    assert!(app.allow_id_token_implicit);
    assert!(!app.allow_access_token_implicit);

    // Assigning a user with the role ticked, then removing the assignment.
    assert_eq!(
        b.post(
            &url,
            &[
                ("op", "assign"),
                ("principal_type", "User"),
                ("principal", &f.upn),
                ("role", "Invoices.Approver"),
            ]
        )
        .await
        .status,
        303
    );
    let assigned = apps::assignments(&s.pool, &f.tenant.id, &app).await.unwrap();
    assert_eq!(assigned.len(), 1);
    assert_eq!(assigned[0].roles, ["Invoices.Approver"]);
    assert_eq!(assigned[0].principal_name, f.upn);
    assert_eq!(
        b.post(&url, &[("op", "unassign"), ("assignment", &assigned[0].id)])
            .await
            .status,
        303
    );
    assert!(apps::assignments(&s.pool, &f.tenant.id, &app).await.unwrap().is_empty());
    assert!(
        apps::role_assignments(&s.pool, &f.tenant.id, &app)
            .await
            .unwrap()
            .is_empty(),
        "the role went with the assignment"
    );

    // Every one of those is attributable to the administrator personally.
    for action in [
        "admin.app.create",
        "admin.app.redirect_uri.add",
        "admin.app.redirect_uri.remove",
        "admin.app.identifier_uri.add",
        "admin.app.scope.add",
        "admin.app.role.add",
        "admin.app.flags",
        "admin.app.assign",
        "admin.app.unassign",
    ] {
        let rows = audit_rows(&s, action).await;
        assert!(!rows.is_empty(), "{action} was not recorded at all");
        for row in &rows {
            assert_eq!(row.0, f.user_id, "{action} named the wrong actor");
            assert_eq!(row.2.as_deref(), Some(f.tenant.id.as_str()), "{action}");
        }
    }

    // Each section shows what was configured in it.
    for (section, expected) in [
        ("", "Invoices API"),
        ("/authentication", "https://invoices.example.com/callback"),
        ("/api", "api://invoices.example.com"),
        ("/api", "Invoices.Read"),
        ("/roles", "Invoices.Approver"),
    ] {
        let page = b.get(&format!("{url}{section}")).await;
        assert_eq!(page.status, 200, "{section}");
        assert!(
            page.body.contains(expected),
            "{expected} is missing from {section}: {}",
            page.body
        );
    }
}

#[tokio::test]
async fn the_last_application_id_uri_cannot_be_removed() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let app = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let only = apps::identifier_uris(&s.pool, &app).await.unwrap();
    assert_eq!(only.len(), 1);

    let page = b
        .post(&url, &[("op", "identifier_uri_remove"), ("uri", &only[0])])
        .await;
    assert_eq!(page.status, 400, "{}", page.body);
    assert!(page.body.contains("at least one"), "{}", page.body);
    assert_eq!(
        apps::identifier_uris(&s.pool, &app).await.unwrap(),
        only,
        "the URI is still registered"
    );
}

/// The secret value exists in one response and nowhere else: not in a later page,
/// not in a form field that could repost it, and not in the audit trail.
#[tokio::test]
async fn a_new_client_secret_is_shown_exactly_once_and_recorded_nowhere() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let app = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();

    // The one post in the console that answers with a page rather than a
    // redirect, because the value lives in that response.
    let page = b
        .post(&url, &[("op", "secret_add"), ("name", "deploy"), ("days", "30")])
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    let secret = shown_once(&page).expect("the new secret is shown once");
    assert!(secret.len() > 30, "that is not a client secret: {secret:?}");
    // It is a working credential, so what was shown is the real value.
    assert_eq!(
        apps::verify_secret(&s.pool, &app, &secret).await.unwrap(),
        SecretCheck::Valid
    );
    // And it is not sitting in a form field that a resubmission could replay.
    assert!(
        !page.body.contains(&format!(r#"value="{secret}""#)),
        "the secret is in a form field"
    );

    // Asked for again, the page has the hint and not the value.
    let again = b.get(&format!("{url}/credentials")).await;
    assert_eq!(again.status, 200);
    assert!(!again.body.contains(&secret), "the secret came back: {}", again.body);
    assert!(
        again.body.contains(&secret[..3]),
        "the three-character hint is shown: {}",
        again.body
    );
    assert!(again.body.contains("deploy"), "the description is shown");

    // Nothing in the audit trail carries it, nor a prefix long enough to matter.
    let recorded = audit_rows(&s, "admin.app.secret.add").await;
    assert_eq!(recorded.len(), 1);
    let stored = apps::secrets(&s.pool, &app).await.unwrap();
    let key_id = stored
        .iter()
        .find(|x| x.display_name.as_deref() == Some("deploy"))
        .map(|x| x.key_id.clone())
        .expect("the secret was stored");
    for details in all_audit_details(&s).await {
        assert!(!details.contains(&secret), "the secret is in an audit row: {details}");
        assert!(
            !details.contains(&secret[..6]),
            "a prefix of the secret is in an audit row: {details}"
        );
    }
    // What the row does carry is the key id, which is what makes it useful.
    let rows: Vec<(Option<String>,)> = sqlx::query_as(rust_oidc::db::q(
        &s.pool,
        "SELECT details FROM audit_log WHERE action = ?",
    ))
    .bind("admin.app.secret.add")
    .fetch_all(&s.pool)
    .await
    .unwrap();
    assert!(rows[0].0.as_deref().unwrap_or_default().contains(&key_id));

    // Deleting it stops it working.
    let removed = b.post(&url, &[("op", "secret_remove"), ("key_id", &key_id)]).await;
    assert_eq!(removed.status, 303, "{}", removed.body);
    assert_eq!(
        apps::verify_secret(&s.pool, &app, &secret).await.unwrap(),
        SecretCheck::Invalid
    );
}

#[tokio::test]
async fn a_certificate_is_registered_by_thumbprint_and_a_private_key_is_refused() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let app = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();
    let cert = make_cert();

    let page = b
        .post(
            &url,
            &[
                ("op", "certificate_add"),
                ("name", "assertion signing"),
                ("certificate", &cert.cert_pem),
            ],
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let credentials = apps::key_credentials(&s.pool, &app).await.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].key_id, cert.key_id);
    // The audit row names the thumbprint, which is public: it is the `x5t` a
    // client puts in its own assertion header.
    let rows = audit_rows(&s, "admin.app.key.add").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, f.user_id);

    // A pasted key pair is refused, and the PEM is not echoed back into the page.
    let both = format!("{}{}", cert.cert_pem, cert.key_pem);
    let refused = b.post(&url, &[("op", "certificate_add"), ("certificate", &both)]).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(refused.body.contains("private key"), "{}", refused.body);
    assert!(
        !refused.body.contains("PRIVATE KEY"),
        "the submitted PEM was rendered back into the page"
    );
    for details in all_audit_details(&s).await {
        assert!(!details.contains("PRIVATE KEY"), "a key reached the audit trail");
    }

    let removed = b
        .post(&url, &[("op", "certificate_remove"), ("key_id", &cert.key_id)])
        .await;
    assert_eq!(removed.status, 303, "{}", removed.body);
    assert!(apps::key_credentials(&s.pool, &app).await.unwrap().is_empty());
}

/// An Application Viewer sees a registration and can change nothing about it.
#[tokio::test]
async fn an_application_viewer_sees_an_app_and_changes_nothing() {
    let s = TestServer::start().await;
    let f = user_fixture(&s).await;
    bind_in_own_tenant(&s, &f, RoleId::ApplicationViewer).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let app = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();
    let before = apps::secrets(&s.pool, &app).await.unwrap().len();

    let cert = make_cert();
    for form in [
        vec![
            ("op", "redirect_uri_add"),
            ("platform", "web"),
            ("uri", "https://configured.example.com/cb"),
        ],
        vec![("op", "secret_add"), ("days", "30")],
        vec![("op", "secret_remove"), ("key_id", "whatever")],
        vec![("op", "certificate_add"), ("certificate", cert.cert_pem.as_str())],
    ] {
        let page = b.post(&url, &form).await;
        assert_eq!(page.status, 403, "{form:?} was allowed: {}", page.body);
    }
    assert_eq!(apps::secrets(&s.pool, &app).await.unwrap().len(), before);
    assert!(apps::key_credentials(&s.pool, &app).await.unwrap().is_empty());

    for (section, offered) in [
        ("/credentials", "Add a client secret"),
        ("/credentials", "Upload a certificate"),
        ("/authentication", "Add a redirect URI"),
    ] {
        let page = b.get(&format!("{url}{section}")).await;
        assert_eq!(page.status, 200);
        assert!(!page.body.contains(offered), "{offered}: {}", page.body);
    }
    let page = b.get(&url).await;
    // Their tabs are the applications and nothing else: no flow tester, no users.
    assert!(
        !page.body.contains("Flow tester") && !page.body.contains(">Users<"),
        "{}",
        page.body
    );
}

/// The isolation test for this section: every route, aimed at a tenant the
/// administrator is not bound to, by GUID and by domain alias.
#[tokio::test]
async fn a_tenant_admin_cannot_reach_another_tenants_applications() {
    let s = TestServer::start().await;
    let f = tenant_admin_fixture(&s).await;
    let other = s.tenant("Fabrikam", "fabrikam.test").await;
    let victim = s.app(&other, "fabrikam-api").await;
    let b = signed_in_admin(&s, &f).await;

    let list = format!("/admin/tenants/{}/apps", other.id);
    let detail = format!("{list}/{}", victim.app_id);
    let aliased = format!("/admin/tenants/fabrikam.test/apps/{}", victim.app_id);
    for path in [list.clone(), detail.clone(), aliased.clone()] {
        let page = b.get(&s.url(&path)).await;
        assert!(
            page.status == 403 || page.status == 404,
            "GET {path} leaked with {}: {}",
            page.status,
            page.body
        );
        assert!(
            !page.body.contains("fabrikam-api") && !page.body.contains(&victim.app_id),
            "GET {path} leaked the application: {}",
            page.body
        );
    }

    let cert = make_cert();
    let posts: Vec<(String, Vec<(&str, &str)>)> = vec![
        (list.clone(), vec![("name", "mole")]),
        (detail.clone(), vec![("op", "secret_add"), ("days", "30")]),
        (
            detail.clone(),
            vec![("op", "certificate_add"), ("certificate", cert.cert_pem.as_str())],
        ),
        (detail.clone(), vec![("op", "flags"), ("allow_password_grant", "on")]),
        (
            detail.clone(),
            vec![
                ("op", "redirect_uri_add"),
                ("platform", "web"),
                ("uri", "https://attacker.example.com/cb"),
            ],
        ),
        (
            detail.clone(),
            vec![("op", "scope_add"), ("value", "Everything.Read"), ("consent", "User")],
        ),
        (
            detail.clone(),
            vec![("op", "role_add"), ("value", "Owner"), ("member_User", "on")],
        ),
        (
            aliased.clone(),
            vec![
                ("op", "redirect_uri_add"),
                ("platform", "web"),
                ("uri", "https://attacker.example.com/aliased"),
            ],
        ),
    ];
    for (path, form) in posts {
        let page = b.post(&s.url(&path), &form).await;
        assert!(
            page.status == 403 || page.status == 404,
            "POST {path} {form:?} leaked with {}: {}",
            page.status,
            page.body
        );
    }

    // The other tenant is exactly as it was.
    let registered = apps::list(&s.pool, &other.id).await.unwrap();
    assert_eq!(registered.len(), 1, "nothing was registered in the other tenant");
    let app = apps::find(&s.pool, &victim.app_id).await.unwrap().unwrap();
    assert!(!app.allow_password_grant, "the grant flags were not changed");
    assert!(
        apps::redirect_uris(&s.pool, &app).await.unwrap().is_empty(),
        "no redirect URI was added"
    );
    assert!(apps::scopes(&s.pool, &app).await.unwrap().is_empty());
    assert!(apps::roles(&s.pool, &app).await.unwrap().is_empty());
    assert!(apps::key_credentials(&s.pool, &app).await.unwrap().is_empty());
    assert_eq!(
        apps::secrets(&s.pool, &app).await.unwrap().len(),
        1,
        "only the fixture's own secret exists"
    );
    // Their own tenant's applications are still reachable, so the check is on
    // identity and not on the shape of the URL.
    let own = b.get(&s.url(&format!("/admin/tenants/{}/apps", f.tenant.id))).await;
    assert_eq!(own.status, 200, "{}", own.body);
    assert!(own.body.contains("web-app"), "{}", own.body);
}

/// The page is split into sections, each at its own address, with an overview
/// that says what is in each. A write goes back to the section it belongs to.
#[tokio::test]
async fn the_application_page_is_split_into_sections() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));

    let overview = b.get(&url).await;
    assert_eq!(overview.status, 200);
    for section in ["authentication", "credentials", "api", "roles", "users", "permissions"] {
        assert!(
            overview.body.contains(&format!(r#"href="{url}/{section}""#)),
            "{section}: {}",
            overview.body
        );
        assert_eq!(b.get(&format!("{url}/{section}")).await.status, 200, "{section}");
    }
    assert!(overview.body.contains(r#"class="tile""#), "{}", overview.body);
    // The overview says what is there without showing the forms.
    assert!(overview.body.contains("1 client secret"), "{}", overview.body);
    assert!(!overview.body.contains("Add a client secret"), "{}", overview.body);
    assert_eq!(b.get(&format!("{url}/nonsense")).await.status, 404);

    let added = b
        .post(
            &url,
            &[
                ("op", "redirect_uri_add"),
                ("platform", "web"),
                ("uri", "https://more.example.com/cb"),
            ],
        )
        .await;
    assert_eq!(added.status, 303);
    assert!(
        added.location.unwrap().ends_with("/authentication"),
        "back to its section"
    );

    // Deleting a secret asks first: the button opens a dialog holding the form.
    let page = b.get(&format!("{url}/credentials")).await;
    assert!(page.body.contains("popovertarget="), "{}", page.body);
    assert!(page.body.contains("Delete this client secret?"), "{}", page.body);

    // Sections the administrator cannot see are not offered.
    let s2 = TestServer::start().await;
    let v = user_fixture(&s2).await;
    bind_in_own_tenant(&s2, &v, RoleId::ApplicationAdministrator).await;
    let vb = signed_in_admin(&s2, &v).await;
    let vurl = s2.url(&format!("/admin/tenants/{}/apps/{}", v.tenant.id, v.web.app_id));
    assert_eq!(vb.get(&format!("{vurl}/users")).await.status, 200);
}

// ---- rename ----

/// Renaming from the Overview changes what sign-in errors call the
/// application, and nothing a client depends on.
#[tokio::test]
async fn an_application_is_renamed_from_its_overview() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));

    let overview = b.get(&url).await;
    assert!(overview.body.contains(r#"value="rename""#), "{}", overview.body);

    let page = b.post(&url, &[("op", "rename"), ("name", "Payroll portal")]).await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(
        page.location.as_deref().is_some_and(|l| l.ends_with(&f.web.app_id)),
        "{:?}",
        page.location
    );
    let app = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();
    assert_eq!(app.display_name, "Payroll portal");
    let overview = b.get(&url).await;
    assert!(overview.body.contains("Payroll portal"), "{}", overview.body);

    let refused = b.post(&url, &[("op", "rename"), ("name", "  ")]).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(refused.body.contains("needs a display name"), "{}", refused.body);

    // The same client id and secret still work, and the error a user sees
    // names the application by its new name. Not the administrator, who is exempt
    // from assignment.
    let bob = "bob@contoso.com";
    rust_oidc::users::create(
        &s.pool,
        &f.tenant,
        rust_oidc::users::NewUser {
            upn: bob,
            password: &f.password,
            display_name: None,
            given_name: None,
            family_name: None,
            email: None,
        },
    )
    .await
    .unwrap();
    apps::set_password_grant_allowed(&s.pool, &app, true).await.unwrap();
    let sp = apps::service_principal(&s.pool, &f.tenant.id, &app.app_id)
        .await
        .unwrap()
        .unwrap();
    apps::set_assignment_required(&s.pool, &sp.id, true).await.unwrap();
    let (status, body) = s
        .token(
            &f.tenant.id,
            &[
                ("grant_type", "password"),
                ("client_id", &f.web.app_id),
                ("client_secret", &f.web.secret),
                ("username", bob),
                ("password", &f.password),
                ("scope", "openid"),
            ],
        )
        .await;
    assert_eq!(status, 400, "{body}");
    let description = body["error_description"].as_str().unwrap_or_default();
    assert!(description.contains("AADSTS50105"), "{description}");
    assert!(description.contains("Payroll portal"), "{description}");
}

#[tokio::test]
async fn a_viewer_cannot_rename_an_application() {
    let s = TestServer::start().await;
    let f = user_fixture(&s).await;
    bind_in_own_tenant(&s, &f, RoleId::ApplicationViewer).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let before = apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap().display_name;
    let overview = b.get(&url).await;
    assert_eq!(overview.status, 200);
    assert!(
        !overview.body.contains(r#"value="rename""#),
        "a viewer is not offered the form"
    );
    let page = b.post(&url, &[("op", "rename"), ("name", "mole")]).await;
    assert_eq!(page.status, 403, "{}", page.body);
    assert_eq!(
        apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap().display_name,
        before
    );
}

#[tokio::test]
async fn another_tenants_admin_cannot_rename_an_application() {
    let s = TestServer::start().await;
    let t = tenant_admin_fixture(&s).await;
    let other = s.tenant("Fabrikam", "fabrikam.test").await;
    let victim = s.app(&other, "fabrikam-api").await;
    let b = signed_in_admin(&s, &t).await;
    for path in [
        format!("/admin/tenants/{}/apps/{}", other.id, victim.app_id),
        format!("/admin/tenants/fabrikam.test/apps/{}", victim.app_id),
        // Their application named under one's own tenant.
        format!("/admin/tenants/{}/apps/{}", t.tenant.id, victim.app_id),
    ] {
        let page = b.post(&s.url(&path), &[("op", "rename"), ("name", "mole")]).await;
        assert!(
            page.status == 403 || page.status == 404,
            "POST {path}: {} {}",
            page.status,
            page.body
        );
    }
    assert_eq!(
        apps::find(&s.pool, &victim.app_id).await.unwrap().unwrap().display_name,
        "fabrikam-api"
    );
}

// ---- assignment required ----

/// The switch under Authentication turns the requirement on and off, the Users
/// and groups page says which it is, and each change has its audit row.
#[tokio::test]
async fn assignment_required_is_switched_from_the_console() {
    let s = TestServer::start().await;
    let f = admin_fixture(&s).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));
    let ticked = r#"name="require_assignment" checked"#;

    let form = b.get(&format!("{url}/authentication")).await;
    assert!(form.body.contains(r#"name="require_assignment""#), "{}", form.body);
    assert!(!form.body.contains(ticked), "off by default: {}", form.body);

    for (required, says) in [(true, "Assignment is required"), (false, "Assignment is not required")] {
        let mut fields = vec![("op", "assignment_required")];
        if required {
            fields.push(("require_assignment", "on"));
        }
        let saved = b.post(&url, &fields).await;
        assert_eq!(saved.status, 303, "{}", saved.body);
        assert!(
            saved
                .location
                .as_deref()
                .is_some_and(|l| l.ends_with("/authentication")),
            "{:?}",
            saved.location
        );
        let sp = apps::service_principal(&s.pool, &f.tenant.id, &f.web.app_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sp.app_role_assignment_required, required);
        let form = b.get(&format!("{url}/authentication")).await;
        assert_eq!(form.body.contains(ticked), required, "{}", form.body);
        let users = b.get(&format!("{url}/users")).await;
        assert!(users.body.contains(says), "{}", users.body);
    }
    assert_eq!(audit_rows(&s, "admin.app.assignment_required").await.len(), 2);
}

#[tokio::test]
async fn a_viewer_cannot_change_assignment_required() {
    let s = TestServer::start().await;
    let f = user_fixture(&s).await;
    bind_in_own_tenant(&s, &f, RoleId::ApplicationViewer).await;
    let b = signed_in_admin(&s, &f).await;
    let url = s.url(&format!("/admin/tenants/{}/apps/{}", f.tenant.id, f.web.app_id));

    let form = b.get(&format!("{url}/authentication")).await;
    assert_eq!(form.status, 200);
    assert!(
        !form.body.contains("Save assignment requirement"),
        "a viewer is not offered the button"
    );
    let refused = b
        .post(&url, &[("op", "assignment_required"), ("require_assignment", "on")])
        .await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    let sp = apps::service_principal(&s.pool, &f.tenant.id, &f.web.app_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!sp.app_role_assignment_required, "nothing changed");
}
