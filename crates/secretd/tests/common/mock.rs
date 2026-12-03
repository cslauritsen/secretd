#![allow(dead_code)]
//! Mock ntfy/webhook receiver and mock OIDC provider (local issuer with a
//! test JWKS).  The RSA keys under `keys/` are throwaway test keys.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// ------------------------------------------------------------------ ntfy

#[derive(Debug, Clone)]
pub struct Received {
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Received {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Default)]
pub struct NtfyState {
    pub received: Mutex<Vec<Received>>,
    /// Respond 500 to this many requests before succeeding (u32::MAX = always).
    pub fail_first: Mutex<u32>,
}

pub struct MockNtfy {
    pub url: String,
    pub state: Arc<NtfyState>,
}

impl MockNtfy {
    pub async fn start(fail_first: u32) -> MockNtfy {
        let state = Arc::new(NtfyState {
            received: Mutex::new(Vec::new()),
            fail_first: Mutex::new(fail_first),
        });
        async fn handler(
            State(st): State<Arc<NtfyState>>,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> impl IntoResponse {
            let hm = headers
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            st.received.lock().unwrap().push(Received {
                headers: hm,
                body: body.to_vec(),
            });
            let mut f = st.fail_first.lock().unwrap();
            if *f > 0 {
                if *f != u32::MAX {
                    *f -= 1;
                }
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
            StatusCode::OK
        }
        let app = Router::new()
            .route("/secretd-alerts", post(handler))
            .with_state(state.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app).await.unwrap();
        });
        MockNtfy {
            url: format!("http://{addr}/secretd-alerts"),
            state,
        }
    }

    pub fn received(&self) -> Vec<Received> {
        self.state.received.lock().unwrap().clone()
    }
}

// ------------------------------------------------------------------ OIDC

pub const KEY_A: &str = include_str!("keys/key_a.pem");
pub const KEY_B: &str = include_str!("keys/key_b.pem");
pub const JWK_A: &str = include_str!("keys/jwk_a.json");
pub const CLIENT_ID: &str = "client-abc";

/// What the mock token endpoint returns for one authorization code.
#[derive(Clone)]
pub struct Plan {
    pub claims: Value,
    /// Sign with key B (not in the JWKS) instead of key A.
    pub bad_signature: bool,
}

#[derive(Default)]
pub struct OidcState {
    pub issuer: Mutex<String>,
    pub plans: Mutex<HashMap<String, Plan>>,
    pub token_requests: Mutex<Vec<HashMap<String, String>>>,
    pub discoveries: Mutex<u32>,
}

pub struct MockOidc {
    pub issuer: String,
    pub state: Arc<OidcState>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

impl MockOidc {
    pub async fn start() -> MockOidc {
        let state = Arc::new(OidcState::default());
        async fn discovery(State(st): State<Arc<OidcState>>) -> Json<Value> {
            *st.discoveries.lock().unwrap() += 1;
            let iss = st.issuer.lock().unwrap().clone();
            Json(json!({
                "issuer": iss,
                "authorization_endpoint": format!("{iss}/authorize"),
                "token_endpoint": format!("{iss}/token"),
                "jwks_uri": format!("{iss}/jwks"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            }))
        }
        async fn jwks() -> Json<Value> {
            let jwk: Value = serde_json::from_str(JWK_A).unwrap();
            Json(json!({ "keys": [jwk] }))
        }
        async fn token(
            State(st): State<Arc<OidcState>>,
            Form(form): Form<HashMap<String, String>>,
        ) -> impl IntoResponse {
            st.token_requests.lock().unwrap().push(form.clone());
            let code = form.get("code").cloned().unwrap_or_default();
            let plan = st.plans.lock().unwrap().get(&code).cloned();
            let Some(plan) = plan else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant"})),
                );
            };
            let pem = if plan.bad_signature { KEY_B } else { KEY_A };
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some("test-key-1".into());
            let jwt = jsonwebtoken::encode(
                &header,
                &plan.claims,
                &jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
            )
            .unwrap();
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "mock-access-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "id_token": jwt,
                })),
            )
        }
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(state.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", l.local_addr().unwrap());
        *state.issuer.lock().unwrap() = issuer.clone();
        tokio::spawn(async move {
            axum::serve(l, app).await.unwrap();
        });
        MockOidc { issuer, state }
    }

    /// Default good claims for `nonce`.
    pub fn claims(&self, nonce: &str) -> Value {
        json!({
            "iss": self.issuer,
            "sub": "1234567890",
            "aud": CLIENT_ID,
            "exp": now() + 600,
            "iat": now(),
            "nonce": nonce,
            "email": "owner@example.com",
            "email_verified": true,
            "amr": ["pwd", "hwk"],
        })
    }

    pub fn plan(&self, code: &str, claims: Value, bad_signature: bool) {
        self.state.plans.lock().unwrap().insert(
            code.to_string(),
            Plan {
                claims,
                bad_signature,
            },
        );
    }

    pub fn last_token_request(&self) -> HashMap<String, String> {
        self.state
            .token_requests
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap()
    }
}

// ------------------------------------------------------- audit receiver

/// How the mock audit receiver answers deliveries that contain a record with
/// `seq >= fail_from_seq` (earlier ones are always answered correctly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvMode {
    Ok,
    /// HTTP 500.
    Down,
    /// Answer correctly, but only after this many milliseconds.
    Slow(u64),
    /// Correct ack, signed with the wrong key.
    BadSig,
    /// Correctly signed ack naming the wrong seq.
    WrongSeq,
}

pub struct RecvState {
    pub rx: secret_audit_receiver::Receiver,
    pub mode: Mutex<RecvMode>,
    pub fail_from_seq: Mutex<u64>,
    pub received: Mutex<Vec<Received>>,
}

/// The reference receiver behind an HTTP server, with failure injection.
pub struct MockAuditReceiver {
    pub url: String,
    pub log: std::path::PathBuf,
    pub state: Arc<RecvState>,
    _dir: tempfile::TempDir,
}

pub const AUDIT_KEY: &str = "hmac-key-value";

impl MockAuditReceiver {
    pub async fn start(mode: RecvMode) -> MockAuditReceiver {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("receiver.jsonl");
        let rx = secret_audit_receiver::Receiver::open(
            &log,
            zeroize::Zeroizing::new(AUDIT_KEY.to_string()),
        )
        .unwrap();
        let state = Arc::new(RecvState {
            rx,
            mode: Mutex::new(mode),
            fail_from_seq: Mutex::new(0),
            received: Mutex::new(Vec::new()),
        });
        async fn handler(
            State(st): State<Arc<RecvState>>,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> axum::response::Response {
            use secret_proto::auditchain::{self, Ack, Delivery};
            let hm = headers
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            st.received.lock().unwrap().push(Received {
                headers: hm,
                body: body.to_vec(),
            });
            let max_seq = serde_json::from_slice::<Delivery>(&body)
                .ok()
                .and_then(|d| d.records.iter().map(|r| r.seq).max())
                .unwrap_or(0);
            let mode = if max_seq >= *st.fail_from_seq.lock().unwrap() {
                *st.mode.lock().unwrap()
            } else {
                RecvMode::Ok
            };
            match mode {
                RecvMode::Down => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                RecvMode::Slow(ms) => {
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await
                }
                _ => {}
            }
            let sig = headers
                .get("x-secretd-signature")
                .and_then(|v| v.to_str().ok());
            let (mut ack, mut ack_sig) = match st.rx.ingest(&body, sig) {
                Ok((a, s, _)) => (a, s),
                Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
            };
            match mode {
                RecvMode::BadSig => ack_sig = auditchain::sign_ack(b"wrong-key", &ack),
                RecvMode::WrongSeq => {
                    let mut a: Ack = serde_json::from_slice(&ack).unwrap();
                    a.seq = a.seq.saturating_sub(1);
                    ack = serde_json::to_vec(&a).unwrap();
                    ack_sig = auditchain::sign_ack(AUDIT_KEY.as_bytes(), &ack);
                }
                _ => {}
            }
            (StatusCode::OK, [("x-secretd-signature", ack_sig)], ack).into_response()
        }
        let app = Router::new()
            .route("/ingest", post(handler))
            .with_state(state.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app).await.unwrap();
        });
        MockAuditReceiver {
            url: format!("http://{addr}/ingest"),
            log,
            state,
            _dir: dir,
        }
    }

    /// From now on, deliveries reaching `seq` get `mode`.
    pub fn fail_from(&self, seq: u64, mode: RecvMode) {
        *self.state.fail_from_seq.lock().unwrap() = seq;
        *self.state.mode.lock().unwrap() = mode;
    }

    pub fn received(&self) -> Vec<Received> {
        self.state.received.lock().unwrap().clone()
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Seqs stored by the receiver.
    pub fn stored_seqs(&self) -> Vec<u64> {
        self.log_text()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["seq"].as_u64())
            .collect()
    }

    /// TOML for a `[[audit.remote]]` block pointing at this receiver.
    /// Keys in `extra` replace the defaults used here.
    pub fn config(&self, required: bool, extra: &str) -> String {
        let defaults = [
            "timeout_secs = 1",
            "attempts = 2",
            "backoff_ms = 10",
            "ack_timeout_secs = 2",
        ];
        let overridden = |d: &str| {
            let key = d.split(' ').next().unwrap();
            extra
                .lines()
                .any(|l| l.split('=').next().map(str::trim) == Some(key))
        };
        let mut t = format!(
            "\n[[audit.remote]]\nname = \"offbox\"\nurl = \"{}\"\nhmac_secret_file = \"{{dir}}/hmac.key\"\nrequired = {required}\n",
            self.url
        );
        for d in defaults.iter().filter(|d| !overridden(d)) {
            t.push_str(d);
            t.push('\n');
        }
        t.push_str(extra);
        t.push('\n');
        t
    }
}
