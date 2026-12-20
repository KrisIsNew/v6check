# DECISIONS: v6check

## 2026-12-20: scope, language and home

- **(Kris) A public repository holding a small self-hostable microservice on an IPv6 or security theme**, runnable under Podman on the existing server.
- **(Kris) IPv6 readiness checker**, chosen over a mail security checker, a security headers checker and a dual-stack whoami.
- **(Kris) Written in Rust.**
- **(Kris) Served from a subdomain of krisisnew.xyz.**
- Defaults picked without asking: the name `v6check`, the host `v6.krisisnew.xyz`, the loopback port 8092 (8090 and 8091 are taken), the `svc-web` user next to the other web containers, the MIT licence, English-only interface.

## 2026-12-20: what a check may do

- **TCP handshake only, on 443 and 80, to public addresses only.** The service is an open endpoint that connects wherever DNS points, so the allow-list (`src/net.rs`) is the main control. It is an allow-list of `2000::/3` minus special-purpose blocks, not a deny-list of private ranges, so a range nobody thought of is refused by default.
- **Mail and name servers are judged from DNS alone.** Connecting to port 25 from a hosting network is often filtered and looks like abuse; port 53 would need a real DNS exchange. AAAA presence is the signal.
- **No request logging.** The domains people check are nobody else's business and there is nothing to debug with them.
- **A checker without IPv6 does not fail the domain.** Reachability drops out of the total and the report says so (`prober_has_ipv6`).

## 2026-12-20: dependencies

- axum, tokio, hickory-resolver, serde, serde_json, futures-util. The rate limiter, cache and health check are a few dozen lines each and are written here rather than pulled in.
- `once_cell` is listed only to switch on its `std` feature: hickory-proto 0.26.4 enables `critical-section` without it and the binary fails to link. Remove when upstream is fixed.
- `cargo audit` could not be run where this was written (no access to the advisory database). It runs in CI on every push and pull request; the first run is the check.
- The container image build (`rust:1-alpine`, musl) was not run locally either; CI is the first build.
