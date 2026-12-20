//! v6check: a small HTTP service that reports how ready a domain is for IPv6.

mod check;
mod domain;
mod limit;
mod net;
mod resolve;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use check::{CheckError, Report};
use limit::RateLimiter;
use resolve::{SystemDns, TcpProber};

const CACHE_TTL: Duration = Duration::from_secs(60);
const CACHE_MAX_ENTRIES: usize = 1000;
const MAX_CONCURRENT_CHECKS: usize = 16;
const CHECK_DEADLINE: Duration = Duration::from_secs(12);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

struct App {
    dns: SystemDns,
    prober: TcpProber,
    limiter: RateLimiter,
    running: Semaphore,
    cache: Mutex<HashMap<String, (Instant, Arc<Report>)>>,
    /// Read the client address from `X-Forwarded-For`. Only safe behind a
    /// reverse proxy that overwrites the header, never when exposed directly.
    trust_forwarded: bool,
}

fn main() {
    let listen: SocketAddr = std::env::var("V6CHECK_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .expect("V6CHECK_LISTEN must be an address such as 0.0.0.0:8080");

    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        std::process::exit(if healthy(listen.port()) { 0 } else { 1 });
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(serve(listen));
}

async fn serve(listen: SocketAddr) {
    let trust_forwarded = std::env::var("V6CHECK_TRUST_FORWARDED").is_ok_and(|v| v == "true");
    let app = Arc::new(App {
        dns: SystemDns::from_system().expect("system resolver configuration"),
        prober: TcpProber::new(PROBE_TIMEOUT),
        // Ten checks at once, then one more every six seconds.
        limiter: RateLimiter::new(10, Duration::from_secs(6), 50_000),
        running: Semaphore::new(MAX_CONCURRENT_CHECKS),
        cache: Mutex::new(HashMap::new()),
        trust_forwarded,
    });
    if !check::Prober::has_ipv6(&app.prober) {
        eprintln!("warning: no IPv6 route from this host; reachability will not be tested");
    }

    let router = Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(stylesheet))
        .route("/assets/app.js", get(script))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/api/v1/check", get(api_check))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(listen).await.expect("bind");
    eprintln!("v6check listening on {listen}");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await
    .expect("server");
}

async fn shutdown() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

/// Used by the container health check; the image has no shell or curl.
fn healthy(port: u16) -> bool {
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    ) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let request = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut reply = [0u8; 12];
    stream.write_all(request).is_ok()
        && stream.read_exact(&mut reply).is_ok()
        && &reply == b"HTTP/1.1 200"
}

const CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; \
                   base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn asset(content_type: &'static str, body: &'static str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        ),
    ];
    (headers, body).into_response()
}

async fn index() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_str!("../assets/index.html"),
    )
}

async fn stylesheet() -> Response {
    asset("text/css; charset=utf-8", include_str!("../assets/app.css"))
}

async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("../assets/app.js"),
    )
}

#[derive(Deserialize)]
struct CheckParams {
    #[serde(default)]
    domain: String,
    /// `text` returns a plain-text report instead of JSON.
    #[serde(default)]
    format: String,
}

fn error(status: StatusCode, message: &str) -> Response {
    let mut response = (status, Json(json!({ "error": message }))).into_response();
    no_store(&mut response);
    response
}

fn no_store(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // The API is public and read-only; any site may call it.
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
}

fn client_ip(app: &App, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if app.trust_forwarded {
        let forwarded = headers
            .get(HeaderName::from_static("x-forwarded-for"))
            .and_then(|value| value.to_str().ok())
            // The right-most entry is the one appended by our own proxy.
            .and_then(|value| value.rsplit(',').next())
            .and_then(|last| last.trim().parse().ok());
        if let Some(ip) = forwarded {
            return ip;
        }
    }
    peer.ip()
}

async fn api_check(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<CheckParams>,
) -> Response {
    let domain = match domain::normalise(&params.domain) {
        Ok(domain) => domain,
        Err(reason) => return error(StatusCode::BAD_REQUEST, reason.message()),
    };

    let now = Instant::now();
    if !app.limiter.allow(client_ip(&app, &headers, peer), now) {
        let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("6"));
        return response;
    }

    let cached = {
        let cache = app.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(&domain)
            .filter(|(at, _)| now.duration_since(*at) < CACHE_TTL)
            .map(|(_, r)| r.clone())
    };
    let report = match cached {
        Some(report) => report,
        None => {
            let Ok(_permit) = app.running.try_acquire() else {
                return error(StatusCode::SERVICE_UNAVAILABLE, "busy, try again shortly");
            };
            let unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let run = check::check(&app.dns, &app.prober, &domain, unix);
            let report = match tokio::time::timeout(CHECK_DEADLINE, run).await {
                Ok(Ok(report)) => Arc::new(report),
                Ok(Err(CheckError::NotFound)) => {
                    return error(StatusCode::NOT_FOUND, "domain not found in DNS");
                }
                Ok(Err(CheckError::Resolver)) => {
                    return error(StatusCode::BAD_GATEWAY, "DNS resolver unavailable");
                }
                Err(_) => return error(StatusCode::GATEWAY_TIMEOUT, "check timed out"),
            };
            let mut cache = app.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() >= CACHE_MAX_ENTRIES {
                cache.retain(|_, (at, _)| now.duration_since(*at) < CACHE_TTL);
                if cache.len() >= CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(domain, (now, report.clone()));
            report
        }
    };

    let mut response = if params.format == "text" {
        let content_type = (
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        ([content_type], report.to_text()).into_response()
    } else {
        Json(&*report).into_response()
    };
    no_store(&mut response);
    response
}
