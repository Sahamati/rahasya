mod service;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use serde_json::json;
use std::{net::SocketAddr, time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use service::{Operation, Service};

const MAX_REQUEST_BYTES: usize = 1_500_000;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

type JobResult = Result<(StatusCode, serde_json::Value), StatusCode>;

struct Job {
    operation: Operation,
    body: Zeroizing<Vec<u8>>,
    result: oneshot::Sender<JobResult>,
}

#[derive(Clone)]
struct HttpState {
    encryption_token: Option<std::sync::Arc<Zeroizing<String>>>,
    signing_token: Option<std::sync::Arc<Zeroizing<String>>>,
    jobs: mpsc::Sender<Job>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = std::env::var("RAHASYA_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()?;
    let config = service::Config::from_env()?;
    let encryption_token = service::credential("CRYPTO")?.map(std::sync::Arc::new);
    let signing_token = service::credential("SIGNING")?.map(std::sync::Arc::new);
    if encryption_token.is_some() {
        eprintln!("Rahasya v2 encryption pilot enabled. Restarting discards in-memory keys.");
    }
    let (jobs, mut requests) = mpsc::channel::<Job>(16);
    let (started, ready) = oneshot::channel();
    let worker = std::thread::Builder::new()
        .name("rahasya-crypto".into())
        .spawn(move || {
            // All native handles stay on their owning thread.
            let service = Service::new(config);
            let mut service = match service {
                Ok(service) => service,
                Err(error) => {
                    let _ = started.send(Err(error));
                    return;
                }
            };
            if started.send(Ok(())).is_err() {
                return;
            }
            while let Some(job) = requests.blocking_recv() {
                if !job.result.is_closed() {
                    let result = service.dispatch(job.operation, &job.body);
                    let _ = job.result.send(result);
                }
            }
        })?;
    ready.await??;

    let state = HttpState {
        encryption_token,
        signing_token,
        jobs,
    };
    let router = Router::new()
        .route(
            "/actuator/health",
            get(|State(state): State<HttpState>| async move {
                if state.jobs.is_closed() {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(json!({"status":"DOWN"})),
                    )
                } else {
                    (StatusCode::OK, axum::Json(json!({"status":"UP"})))
                }
            }),
        )
        .route("/crypto/v2/{*path}", any(crypto))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!("Rahasya Rust v2 listening on {}", listener.local_addr()?);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown())
        .await?;
    worker
        .join()
        .map_err(|_| std::io::Error::other("Rahasya worker stopped unexpectedly"))?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn crypto(
    State(state): State<HttpState>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response {
    let Some((operation, method, signing)) = Operation::route(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let token = if signing {
        &state.signing_token
    } else {
        &state.encryption_token
    };
    let Some(token) = token else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if *request.method() != method {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, method.as_str())],
        )
            .into_response();
    }
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|value| token.as_bytes().ct_eq(value.as_bytes()).into());
    let mut response = if authorized {
        dispatch(state, operation, request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn dispatch(state: HttpState, operation: Operation, request: Request<Body>) -> Response {
    let body = if request.method() == Method::POST {
        let content_type = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok());
        if !content_type.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
        match tokio::time::timeout(
            REQUEST_READ_TIMEOUT,
            to_bytes(request.into_body(), MAX_REQUEST_BYTES),
        )
        .await
        {
            Ok(Ok(data)) => Zeroizing::new(data.to_vec()),
            Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
        }
    } else {
        Zeroizing::new(Vec::new())
    };
    let (result, response) = oneshot::channel();
    if state
        .jobs
        .try_send(Job {
            operation,
            body,
            result,
        })
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match response.await {
        Ok(Ok((status, body))) => (status, axum::Json(body)).into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
