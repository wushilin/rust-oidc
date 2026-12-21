//! A refused sign-in is answered no sooner than 300 ms after the form arrived,
//! on every page that takes a password, so its speed does not say why.
//!
//! The account is locked, which is refused before the password is weighed: the
//! quickest refusal there is, and one that fails here without the wait.

mod common;

use common::*;
use rust_oidc::util::now;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FLOOR: Duration = Duration::from_millis(300);
const LOCKED: &str = "AADSTS50053";

async fn locked_alice(s: &TestServer) -> UserFixture {
    let f = admin_fixture(s).await;
    sqlx::query(rust_oidc::db::q(
        &s.pool,
        "UPDATE users SET failed_logins = 10, locked_until = ? WHERE id = ?",
    ))
    .bind(now() + 3600)
    .bind(&f.user_id)
    .execute(&s.pool)
    .await
    .unwrap();
    f
}

/// The hidden fields of a sign-in page, and a password.
fn sign_in_form(page: &Page, f: &UserFixture) -> Vec<(String, String)> {
    let mut form: Vec<(String, String)> = ["csrf", "request", "op", "user_code"]
        .iter()
        .filter_map(|name| Some((name.to_string(), page.field(name)?)))
        .collect();
    if !form.iter().any(|(name, _)| name == "op") {
        form.push(("op".into(), "login".into()));
    }
    form.push(("upn".into(), f.upn.clone()));
    form.push(("password".into(), f.password.clone()));
    form
}

#[tokio::test]
async fn every_page_that_takes_a_password_holds_its_refusal() {
    let s = TestServer::start().await;
    let f = locked_alice(&s).await;
    let device: serde_json::Value = s
        .http
        .post(s.url(&format!("/{}/oauth2/v2.0/devicecode", f.tenant.id)))
        .form(&[("client_id", f.web.app_id.as_str()), ("scope", "openid")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_code = device["user_code"].as_str().unwrap();
    let authorize = format!(
        "/{}/oauth2/v2.0/authorize?client_id={}&response_type=code&redirect_uri={REDIRECT}&scope=openid",
        f.tenant.id, f.web.app_id
    );
    for entry in [
        authorize,
        format!("/{}/myaccount", f.tenant.id),
        format!("/{}/oauth2/deviceauth?user_code={user_code}", f.tenant.id),
        "/admin".to_string(),
    ] {
        let b = Browser::new();
        let page = b.get(&s.url(&entry)).await;
        let form = sign_in_form(&page, &f);
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let action = page.form_action();
        let asked = Instant::now();
        let refused = b.post_form(&action, &form).await;
        let took = asked.elapsed();
        assert!(
            // The console never says that an account is locked.
            refused.body.contains(LOCKED) || refused.body.contains("is not correct"),
            "{entry}: {} {}",
            refused.status,
            refused.body
        );
        assert!(took >= FLOOR, "{entry}: {took:?}");
    }
}

#[tokio::test]
async fn the_password_grant_holds_its_refusal() {
    let s = TestServer::start().await;
    let f = locked_alice(&s).await;
    let web = rust_oidc::apps::find(&s.pool, &f.web.app_id).await.unwrap().unwrap();
    rust_oidc::apps::set_password_grant_allowed(&s.pool, &web, true)
        .await
        .unwrap();
    let asked = Instant::now();
    let (status, body) = s
        .token(
            &f.tenant.id,
            &[
                ("grant_type", "password"),
                ("client_id", &f.web.app_id),
                ("client_secret", &f.web.secret),
                ("username", &f.upn),
                ("password", &f.password),
                ("scope", "openid"),
            ],
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains(LOCKED), "{body}");
    assert!(asked.elapsed() >= FLOOR);
}

/// Every file that checks a password or a code is one whose refusals are held:
/// by the layer on its routes (`routes/mod.rs`), or by itself. A new one fails
/// here until its refusals are held and it is added.
#[test]
fn every_file_that_checks_a_password_or_a_code_holds_its_refusals() {
    const HELD: &[&str] = &[
        "src/admin/routes.rs",
        "src/routes/auth_api.rs",
        "src/routes/authorize.rs",
        "src/routes/device.rs",
        "src/routes/myaccount.rs",
        // The password grant, held in routes/token.rs.
        "src/routes/user_grants.rs",
    ];
    /// The gateway, which every one of them asks.
    const GATEWAY: &str = "src/credentials.rs";
    const CALLS: &[&str] = &[
        "credentials::verify_",
        "credentials::confirm_with_code",
        "mfa::verify_new(",
    ];
    assert_eq!(files_with(CALLS, &[GATEWAY]), HELD);
}

/// Nobody goes round the gateway: the checks behind it, and the lockout count,
/// are asked by `src/credentials.rs` alone.
#[test]
fn only_the_gateway_checks_a_credential() {
    /// Where the checks themselves are written.
    const CHECKS: &[&str] = &["src/access.rs", "src/mfa.rs", "src/users.rs"];
    const CALLS: &[&str] = &[
        "users::authenticate",
        "access::authenticate",
        "settle_attempt(",
        "mfa::check",
    ];
    assert_eq!(files_with(CALLS, CHECKS), ["src/credentials.rs"]);
}

/// The files under `src/` with a line of code containing one of `calls`, sorted,
/// leaving out `except`.
fn files_with(calls: &[&str], except: &[&str]) -> Vec<String> {
    fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut checking: Vec<String> = files
        .iter()
        .filter(|path| {
            let source = std::fs::read_to_string(path).unwrap();
            source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .any(|line| calls.iter().any(|call| line.contains(call)))
        })
        .map(|path| path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"))
        .filter(|path| !except.contains(&path.as_str()))
        .collect();
    checking.sort();
    checking
}

/// The clock starts when the form has arrived, not when it began to: sending it
/// slowly does not use the wait up.
#[tokio::test]
async fn a_form_sent_slowly_is_held_all_the_same() {
    let s = TestServer::start().await;
    let url = reqwest::Url::parse(&s.url("/admin/signin")).unwrap();
    let host = format!("{}:{}", url.host_str().unwrap(), url.port().unwrap());
    let mut conn = tokio::net::TcpStream::connect(&host).await.unwrap();
    let body = "upn=nobody&password=x";
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
        url.path(),
        body.len()
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();
    tokio::time::sleep(FLOOR + Duration::from_millis(100)).await;
    let sent = Instant::now();
    conn.write_all(body.as_bytes()).await.unwrap();
    let mut first = [0u8; 12];
    conn.read_exact(&mut first).await.unwrap();
    let took = sent.elapsed();
    assert!(!first.starts_with(b"HTTP/1.1 3"), "refused, not signed in");
    assert!(took >= FLOOR, "{took:?}");
}
