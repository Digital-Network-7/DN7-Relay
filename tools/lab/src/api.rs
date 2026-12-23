//! Lab-only HTTP API. The caller supplies the loopback TLS listener.
//! No ambient browser credentials, CORS, redirects or request logging.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, post},
};
use dn7_protocol::{
    types::{SequenceNumber, SessionId},
    v1::{
        MAX_JSON_BYTES,
        control::{Revoked, ServerMessage},
        http::{self, CreateSession, Issued},
    },
};
use ring::{hmac, rand::SystemRandom};
use tokio::sync::broadcast;

use crate::issuer::{IssueError, Issuer};

const KEY: &str = "idempotency-key";
const GENERATION: &str = "x-ticket-generation";

#[derive(Clone)]
struct Api {
    issuer: Arc<Mutex<Issuer>>,
    revocations: broadcast::Sender<(u64, Revoked)>,
}

impl Api {
    fn lock(&self) -> Result<MutexGuard<'_, Issuer>, StatusCode> {
        self.issuer
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

struct Bearer {
    key: hmac::Key,
    tag: hmac::Tag,
}

/// All paths, including rejection responses, pass through the same auth gate.
pub fn router(
    state: Arc<Mutex<Issuer>>,
    revocations: broadcast::Sender<(u64, Revoked)>,
    token: String,
) -> Router {
    let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .expect("lab authentication key generation");
    let tag = hmac::sign(&key, token.as_bytes());
    let auth = Arc::new(Bearer { key, tag });
    Router::new()
        .route("/api/v1/sessions", post(create))
        .route("/api/v1/sessions/status", post(status))
        .route("/api/v1/sessions/replace", post(replace))
        .route("/api/v1/sessions/{id}", delete(cancel))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
        .layer(middleware::from_fn_with_state(auth, authenticate))
        .with_state(Api {
            issuer: state,
            revocations,
        })
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

async fn authenticate(State(auth): State<Arc<Bearer>>, mut req: Request, next: Next) -> Response {
    let valid = single(req.headers(), header::AUTHORIZATION.as_str())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| {
            token.len() == 64
                && token.bytes().all(|b| b.is_ascii_graphic())
                && hmac::verify(&auth.key, token.as_bytes(), auth.tag.as_ref()).is_ok()
        });
    let mut response = if req.uri().query().is_some() {
        StatusCode::BAD_REQUEST.into_response()
    } else if !valid {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    } else {
        req.headers_mut().remove(header::AUTHORIZATION);
        next.run(req).await
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn http_error(error: IssueError) -> StatusCode {
    match error {
        IssueError::InvalidKey => StatusCode::BAD_REQUEST,
        IssueError::Denied => StatusCode::FORBIDDEN,
        IssueError::Conflict | IssueError::Duplicate => StatusCode::CONFLICT,
        IssueError::NotFound => StatusCode::NOT_FOUND,
        IssueError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

// Decode the original bytes so duplicate keys and non-integer numeric spellings
// cannot disappear during a JSON round trip.
fn intent<'a>(headers: &'a HeaderMap, body: &[u8]) -> Result<(&'a str, CreateSession), StatusCode> {
    let key = single(headers, KEY).ok_or(StatusCode::BAD_REQUEST)?;
    let request = http::decode_request(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((key, request))
}

fn issued(status: StatusCode, grant: Issued) -> Result<Response, StatusCode> {
    let bytes = http::encode_issued(&grant).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn create(
    State(api): State<Api>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let (key, request) = intent(&headers, &body)?;
    let grant = api
        .lock()?
        .issue(key, request, Instant::now())
        .map_err(http_error)?;
    issued(StatusCode::CREATED, grant)
}

async fn status(
    State(api): State<Api>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let (key, request) = intent(&headers, &body)?;
    let (session_id, state, generation) = api
        .lock()?
        .status(key, &request, Instant::now())
        .map_err(http_error)?;
    Ok(Json(
        serde_json::json!({ "session_id": session_id, "state": state, "generation": generation }),
    )
    .into_response())
}

async fn replace(
    State(api): State<Api>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let (key, request) = intent(&headers, &body)?;
    let expected = single(&headers, GENERATION)
        .and_then(|s| s.parse::<SequenceNumber>().ok())
        .filter(|generation| generation.get() != 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let grant = api
        .lock()?
        .replace_ticket(key, &request, expected, Instant::now())
        .map_err(http_error)?;
    issued(StatusCode::OK, grant)
}

async fn cancel(
    State(api): State<Api>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    if !body.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let id = id
        .parse::<SessionId>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut issuer = api.lock()?;
    // Commit cancellation and capture its destination under the same lock.
    if let Some(ServerMessage::Revoked(event)) = issuer.cancel(id) {
        let epoch = issuer
            .current_epoch()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if api.revocations.send((epoch, event)).is_err() {
            issuer.disconnect(epoch);
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use dn7_protocol::{
        types::RequestId,
        v1::{
            Correlated,
            control::{Redeem, RelayMessage},
        },
    };
    use std::time::Duration;
    use tower::ServiceExt;
    use uuid::Uuid;

    const ROOT: &str = "/api/v1/sessions";
    const STATUS: &str = "/api/v1/sessions/status";
    const REPLACE: &str = "/api/v1/sessions/replace";
    const PROFILE: &[u8] = include_bytes!(
        "../../../.deps/DN7-Core-transfer-v1/contracts/v1/fixtures/valid/request/create.json"
    );

    struct Lab {
        api: Router,
        issuer: Arc<Mutex<Issuer>>,
        epoch: u64,
        rx: broadcast::Receiver<(u64, Revoked)>,
    }

    impl Lab {
        fn new() -> Self {
            let mut issuer = Issuer::new(
                "wss://127.0.0.1:8473/ws/v1/terminal".into(),
                Duration::from_secs(60),
            );
            let epoch = issuer.bind(Uuid::new_v4());
            let issuer = Arc::new(Mutex::new(issuer));
            let (events, rx) = broadcast::channel(4);
            let api = router(issuer.clone(), events, "a".repeat(64));
            Self {
                api,
                issuer,
                epoch,
                rx,
            }
        }

        async fn call(&self, request: Request, expected: StatusCode) -> Bytes {
            let response = self.api.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
            to_bytes(response.into_body(), MAX_JSON_BYTES)
                .await
                .unwrap()
        }

        async fn issue(&self) -> Issued {
            let wire = self.call(submit(ROOT), StatusCode::CREATED).await;
            http::decode_issued(&wire).unwrap()
        }

        fn redeem(&self, issued: Issued) -> ServerMessage {
            let msg = RelayMessage::Redeem(Correlated {
                request_id: RequestId::try_from(Uuid::new_v4()).unwrap(),
                payload: Redeem {
                    session_id: issued.session_id,
                    ticket: issued.ticket,
                },
            });
            self.issuer
                .lock()
                .unwrap()
                .handle(self.epoch, msg, Instant::now())
        }
    }

    fn submit(path: &str) -> Request {
        Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", "a".repeat(64)))
            .header(KEY, "lab-request")
            .body(Body::from(PROFILE))
            .unwrap()
    }

    fn revoke(id: SessionId) -> Request {
        Request::delete(format!("{ROOT}/{id}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", "a".repeat(64)))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn authentication_precedes_payload_read_and_covers_every_route() {
        let lab = Lab::new();
        for path in [ROOT, STATUS, REPLACE, "/missing"] {
            let req = Request::post(path)
                .body(Body::from(vec![0; MAX_JSON_BYTES + 1]))
                .unwrap();
            assert!(lab.call(req, StatusCode::UNAUTHORIZED).await.is_empty());
        }
        let mut bad = submit(ROOT);
        bad.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", "b".repeat(64)).parse().unwrap(),
        );
        lab.call(bad, StatusCode::UNAUTHORIZED).await;
        let mut duplicate = submit(ROOT);
        duplicate.headers_mut().append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        lab.call(duplicate, StatusCode::UNAUTHORIZED).await;
        let mut query = submit("/api/v1/sessions?ticket=rejected");
        query.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://elsewhere.invalid"),
        );
        assert!(lab.call(query, StatusCode::BAD_REQUEST).await.is_empty());
        let issued = lab.issue().await;
        let mut cancel = revoke(issued.session_id);
        cancel.headers_mut().remove(header::AUTHORIZATION);
        lab.call(cancel, StatusCode::UNAUTHORIZED).await;
        assert!(matches!(lab.redeem(issued), ServerMessage::Accepted(_)));
    }

    #[tokio::test]
    async fn bounded_raw_request_rejects_ambiguous_headers_and_duplicate_json() {
        let lab = Lab::new();
        let mut missing = submit(ROOT);
        missing.headers_mut().remove(KEY);
        lab.call(missing, StatusCode::BAD_REQUEST).await;
        let mut duplicate = submit(ROOT);
        duplicate
            .headers_mut()
            .append(KEY, HeaderValue::from_static("other"));
        lab.call(duplicate, StatusCode::BAD_REQUEST).await;
        let mut oversized = submit(ROOT);
        *oversized.body_mut() = Body::from(vec![b' '; MAX_JSON_BYTES + 1]);
        lab.call(oversized, StatusCode::PAYLOAD_TOO_LARGE).await;
        let mut duplicate = submit(ROOT);
        let original = std::str::from_utf8(PROFILE).unwrap();
        *duplicate.body_mut() =
            Body::from(original.replacen('{', r#"{"pur\u0070ose":"terminal","#, 1));
        lab.call(duplicate, StatusCode::BAD_REQUEST).await;
        let mut boundary = submit(ROOT);
        let mut bytes = PROFILE.to_vec();
        bytes.resize(MAX_JSON_BYTES, b' ');
        *boundary.body_mut() = Body::from(bytes);
        lab.call(boundary, StatusCode::CREATED).await;
    }

    #[tokio::test]
    async fn status_has_no_secret_and_ticket_replacement_uses_the_expected_generation() {
        let lab = Lab::new();
        lab.call(submit(STATUS), StatusCode::NOT_FOUND).await;
        let old = lab.issue().await;
        lab.call(submit(ROOT), StatusCode::CONFLICT).await;
        let info = lab.call(submit(STATUS), StatusCode::OK).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&info).unwrap(),
            serde_json::json!({"session_id": old.session_id, "state": "issued", "generation": "1"})
        );
        lab.call(submit(REPLACE), StatusCode::BAD_REQUEST).await;
        for bad in ["0", "01", "-1"] {
            let mut req = submit(REPLACE);
            req.headers_mut()
                .insert(GENERATION, HeaderValue::from_static(bad));
            lab.call(req, StatusCode::BAD_REQUEST).await;
        }
        let mut req = submit(REPLACE);
        req.headers_mut()
            .insert(GENERATION, HeaderValue::from_static("1"));
        let current = http::decode_issued(&lab.call(req, StatusCode::OK).await).unwrap();
        assert_eq!(current.session_id, old.session_id);
        assert!(matches!(lab.redeem(old), ServerMessage::Error(_)));
        assert!(matches!(lab.redeem(current), ServerMessage::Accepted(_)));
    }

    #[tokio::test]
    async fn deleting_a_pending_ticket_does_not_broadcast_an_unrelated_revocation() {
        let mut lab = Lab::new();
        let pending = lab.issue().await;
        lab.call(revoke(pending.session_id), StatusCode::NO_CONTENT)
            .await;
        assert!(matches!(lab.redeem(pending), ServerMessage::Error(_)));
        assert!(lab.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_missing_control_receiver_fences_the_channel_without_undoing_cancel() {
        let mut lab = Lab::new();
        let issued = lab.issue().await;
        let id = issued.session_id;
        assert!(matches!(lab.redeem(issued), ServerMessage::Accepted(_)));
        // Replace the only subscription with an unrelated receiver.
        lab.rx = broadcast::channel(1).1;
        lab.call(revoke(id), StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(lab.issuer.lock().unwrap().current_epoch().is_none());
        let status = lab.call(submit(STATUS), StatusCode::OK).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&status).unwrap()["state"],
            "failed"
        );
    }

    #[tokio::test]
    async fn deleting_a_live_session_broadcasts_the_exact_epoch_and_lease() {
        let mut lab = Lab::new();
        let issued = lab.issue().await;
        let ServerMessage::Accepted(grant) = lab.redeem(issued) else {
            panic!("missing grant")
        };
        let id = grant.payload.session_id;
        lab.call(revoke(id), StatusCode::NO_CONTENT).await;
        let (epoch, event) = lab.rx.try_recv().unwrap();
        assert_eq!(epoch, lab.epoch);
        assert_eq!(event.session_id, id);
        assert_eq!(event.session_lease_id, grant.payload.session_lease_id);
        assert!(lab.rx.try_recv().is_err());
    }
}
