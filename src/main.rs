//! v6check: a small HTTP service about IPv6. It tells a visitor what their
//! own connection looks like, reports how ready a domain is, and explains
//! any address pasted into it.

mod addr;
mod cache;
mod check;
mod client;
mod domain;
mod limit;
mod net;
mod resolve;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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

use cache::TtlCache;
use check::{CheckError, Report};
use client::WhoAmI;
use limit::RateLimiter;
use resolve::{SystemDns, TcpProber};

/// The commit this binary was built from, set by the image build. Lets the
/// page link to the exact source that is running.
const COMMIT: Option<&str> = option_env!("V6CHECK_COMMIT");

const MAX_CONCURRENT_CHECKS: usize = 16;
const CHECK_DEADLINE: Duration = Duration::from_secs(12);
const WHOAMI_DEADLINE: Duration = Duration::from_secs(6);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

struct App {
    dns: SystemDns,
    prober: TcpProber,
    check_limiter: RateLimiter,
    whoami_limiter: RateLimiter,
    running: Semaphore,
    reports: TtlCache<Arc<Report>>,
    visitors: TtlCache<Arc<WhoAmI>>,
    /// Read the client address from `X-Forwarded-For`. Only safe behind a
    /// reverse proxy that overwrites the header, never when exposed directly.
    trust_forwarded: bool,
    /// Ask Team Cymru which network announces a visitor's prefix.
    operator_lookup: bool,
    /// Host names that resolve over one protocol only; the page uses them
    /// to test each protocol separately.
    ipv4_host: Option<String>,
    ipv6_host: Option<String>,
    csp: HeaderValue,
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

/// A host name from the environment, validated like any other input.
fn host_from_env(variable: &str) -> Option<String> {
    let value = std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())?;
    Some(domain::normalise(&value).unwrap_or_else(|_| panic!("{variable} must be a host name")))
}

fn content_security_policy(extra_hosts: [&Option<String>; 2]) -> HeaderValue {
    let mut connect = String::from("'self'");
    for host in extra_hosts.into_iter().flatten() {
        connect.push_str(" https://");
        connect.push_str(host);
    }
    let policy = format!(
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
         connect-src {connect}; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    HeaderValue::from_str(&policy).expect("validated host names are valid header text")
}

async fn serve(listen: SocketAddr) {
    let flag = |name: &str| std::env::var(name).ok();
    let ipv4_host = host_from_env("V6CHECK_IPV4_HOST");
    let ipv6_host = host_from_env("V6CHECK_IPV6_HOST");
    let app = Arc::new(App {
        dns: SystemDns::from_system().expect("system resolver configuration"),
        prober: TcpProber::new(PROBE_TIMEOUT),
        // Ten checks at once, then one more every six seconds.
        check_limiter: RateLimiter::new(10, Duration::from_secs(6), 50_000),
        // One page view asks up to three times; cached answers are free.
        whoami_limiter: RateLimiter::new(20, Duration::from_secs(3), 50_000),
        running: Semaphore::new(MAX_CONCURRENT_CHECKS),
        reports: TtlCache::new(Duration::from_secs(60), 1000),
        visitors: TtlCache::new(Duration::from_secs(3600), 5000),
        trust_forwarded: flag("V6CHECK_TRUST_FORWARDED").as_deref() == Some("true"),
        operator_lookup: flag("V6CHECK_OPERATOR_LOOKUP").as_deref() != Some("off"),
        csp: content_security_policy([&ipv4_host, &ipv6_host]),
        ipv4_host,
        ipv6_host,
    });
    if !check::Prober::has_ipv6(&app.prober) {
        eprintln!("warning: no IPv6 route from this host; reachability will not be tested");
    }

    let router = Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(stylesheet))
        .route("/assets/app.js", get(script))
        .route("/favicon.svg", get(favicon))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/api/v1/config", get(api_config))
        .route("/api/v1/whoami", get(api_whoami))
        .route("/api/v1/address", get(api_address))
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

fn asset(app: &App, content_type: &'static str, body: &'static str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (header::CONTENT_SECURITY_POLICY, app.csp.clone()),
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

async fn index(State(app): State<Arc<App>>) -> Response {
    asset(
        &app,
        "text/html; charset=utf-8",
        include_str!("../assets/index.html"),
    )
}

async fn stylesheet(State(app): State<Arc<App>>) -> Response {
    asset(
        &app,
        "text/css; charset=utf-8",
        include_str!("../assets/app.css"),
    )
}

async fn script(State(app): State<Arc<App>>) -> Response {
    asset(
        &app,
        "text/javascript; charset=utf-8",
        include_str!("../assets/app.js"),
    )
}

fn error(status: StatusCode, message: &str) -> Response {
    api(status, Json(json!({ "error": message })).into_response())
}

fn too_many_requests(retry_after: &'static str) -> Response {
    let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static(retry_after));
    response
}

/// Headers shared by every API answer.
fn api(status: StatusCode, mut response: Response) -> Response {
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // The API is public and read-only; any site may call it. The page itself
    // relies on this to reach the single-protocol host names.
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

fn plain_text(body: String) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        body,
    )
        .into_response()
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

async fn api_config(State(app): State<Arc<App>>) -> Response {
    let body = json!({
        "ipv4_host": app.ipv4_host,
        "ipv6_host": app.ipv6_host,
        "version": env!("CARGO_PKG_VERSION"),
        "commit": COMMIT.filter(|commit| !commit.is_empty()),
    });
    api(StatusCode::OK, Json(body).into_response())
}

async fn favicon(State(app): State<Arc<App>>) -> Response {
    asset(&app, "image/svg+xml", include_str!("../assets/favicon.svg"))
}

#[derive(Deserialize)]
struct FormatParams {
    /// `text` returns plain text instead of JSON.
    #[serde(default)]
    format: String,
}

async fn api_whoami(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<FormatParams>,
) -> Response {
    let ip = client_ip(&app, &headers, peer);
    let now = Instant::now();
    let key = ip.to_string();

    let me = match app.visitors.get(&key, now) {
        Some(me) => me,
        None => {
            if !app.whoami_limiter.allow(ip, now) {
                return too_many_requests("3");
            }
            let lookup = client::whoami(&app.dns, ip, app.operator_lookup);
            let me = match tokio::time::timeout(WHOAMI_DEADLINE, lookup).await {
                Ok(me) => Arc::new(me),
                // DNS is slow or down: the address itself still needs no lookup.
                Err(_) => Arc::new(WhoAmI::bare(addr::describe(ip))),
            };
            if me.complete {
                app.visitors.put(key, me.clone(), now);
            }
            me
        }
    };

    let body = if params.format == "text" {
        plain_text(me.to_text())
    } else {
        Json(&*me).into_response()
    };
    api(StatusCode::OK, body)
}

#[derive(Deserialize)]
struct AddressParams {
    #[serde(default)]
    ip: String,
}

/// Explains an address. Pure computation: no lookups, so no rate limit.
async fn api_address(Query(params): Query<AddressParams>) -> Response {
    match addr::parse(&params.ip) {
        Some(ip) => api(StatusCode::OK, Json(addr::describe(ip)).into_response()),
        None => error(StatusCode::BAD_REQUEST, "not an IP address"),
    }
}

#[derive(Deserialize)]
struct CheckParams {
    #[serde(default)]
    domain: String,
    /// `text` returns a plain-text report instead of JSON.
    #[serde(default)]
    format: String,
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
    if !app
        .check_limiter
        .allow(client_ip(&app, &headers, peer), now)
    {
        return too_many_requests("6");
    }

    let report = match app.reports.get(&domain, now) {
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
            app.reports.put(domain, report.clone(), now);
            report
        }
    };

    let body = if params.format == "text" {
        plain_text(report.to_text())
    } else {
        Json(&*report).into_response()
    };
    api(StatusCode::OK, body)
}
