//! How soon a refused sign-in is answered.
//!
//! A check that stops early (an unknown name, an account locked, not assigned or
//! over its limit) would answer sooner than one that weighs a password and a
//! code, and say so by its speed. So no refusal is answered before
//! [`REJECTION_FLOOR`]. The Auth API and the password grant hold their own
//! failed checks; the sign-in pages are covered by [`hold_unfinished_sign_in`].
//!
//! It is held where the answer leaves, not inside the check: what follows a
//! check (counting the failure, its audit row, the code page) differs by reason
//! too, and a wait inside would keep a database connection. `tests/rejection_floor.rs`
//! fails when a new file checks a password or a code without being listed there.

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Request};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::time::Instant;

/// The soonest a refusal is answered, from when the whole request had arrived.
/// Well above what a check takes; one that takes longer is answered as soon as
/// it is done.
pub const REJECTION_FLOOR: Duration = Duration::from_millis(300);

/// Wait until [`REJECTION_FLOOR`] after `received`, or not at all if that has
/// passed.
pub async fn hold(received: Instant) {
    tokio::time::sleep_until(received + REJECTION_FLOOR).await;
}

/// For the routes a sign-in form is posted to: every answer but a redirect,
/// which is how a finished sign-in leaves, is held to the floor.
///
/// Not only the errors: where MFA is enforced a right and a wrong password both
/// lead to the code page, and the time must not tell them apart. The body is read
/// before the clock starts, or a form sent slowly would use the floor up and
/// show the difference again.
pub async fn hold_unfinished_sign_in(request: Request, next: Next) -> Response {
    if request.method() != Method::POST {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let body = match Bytes::from_request(Request::from_parts(parts.clone(), body), &()).await {
        Ok(b) => b,
        Err(refused) => return refused.into_response(),
    };
    let received = Instant::now();
    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    if !response.status().is_redirection() {
        hold(received).await;
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_refusal_waits_only_for_what_is_left_of_the_floor() {
        let received = Instant::now();
        hold(received).await;
        assert!(received.elapsed() >= REJECTION_FLOOR);

        // Already late: answered at once.
        let received = Instant::now() - Duration::from_secs(1);
        let asked = Instant::now();
        hold(received).await;
        assert!(asked.elapsed() < REJECTION_FLOOR / 2);
    }
}
