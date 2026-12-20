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

## 2026-12-20: connection test, operator lookup and address inspector

- **(Kris) The service should also tell a visitor whether they have IPv6, identify the provider or tunnel, cover DNS, and get a proper interface.**
- **Three protocol tests from three host names.** The only way to learn from a browser which protocols work is to fetch a name that offers one of them. The names are configuration (`V6CHECK_IPV4_HOST`, `V6CHECK_IPV6_HOST`), default `v4only` and `v6only` under krisisnew.xyz: one label deep so a wildcard certificate covers them.
- **Provider from Team Cymru over DNS, not a bundled database.** No data file to ship or refresh and no new dependency; the existing resolver does it. The cost is that a third party sees a query per visitor, so only the /48 or /24 is sent, answers are cached for an hour, and `V6CHECK_OPERATOR_LOOKUP=off` removes it.
- **Tunnel detection is a hint.** Certain from the address for 6to4, Teredo and NAT64; a guess by AS number for Hurricane Electric and Cloudflare. The wording in the interface says "probably".
- **The hardware address is shown when the address contains it.** A visitor with an EUI-64 address is already publishing it to every server; saying so is the useful part.
- **Not built: a test of the visitor's DNS resolver** (whether it can reach IPv6-only name servers) and a path-MTU test. Both need infrastructure beyond one container: a delegated zone on IPv6-only authoritative servers, and a host with a deliberately small MTU.
- **Interface: three views on one page, hash-routed, no framework.** Colours and type stacks are copied from the design system's dark theme; the fonts themselves are not shipped, so the fallbacks render. Tabs are not a component in the design system yet; this is a plain link row with the signal line and wants a brief for Claude Design before it is reused elsewhere.
- **The visitor cache holds addresses in memory for an hour.** It is what keeps one page view from costing three sets of lookups. The footer says so instead of claiming nothing is kept.

## 2026-12-20: the page says where it comes from

- **(Kris) Link the page to the author's site, the repository and the licence, in the spirit of open source.**
- The footer names the MIT licence, links the source and credits KrisIsNew by brand only. The image build bakes the commit into the binary (`V6CHECK_COMMIT`), so a running instance links to the exact source it was built from; a local `cargo build` has no commit and shows no build link.
- Security reports go through GitHub's private advisories, so no contact address appears in the repository.

## 2026-12-20: repository hygiene

- **(Kris) Set the repository up as a proper open source project.**
- Added `SECURITY.md`, `CONTRIBUTING.md`, a code of conduct, issue and pull request templates and a Dependabot configuration (cargo grouped into one weekly pull request, GitHub Actions and the Docker base image weekly).
- The code of conduct is a short text of our own rather than a standard one: the standard texts require a contact address, and no personal address goes into the repository.
- Repository settings made the same day, recorded here because they are not in the tree: a ruleset on `main` (pull request required with no approvals, `test` and `audit` must pass, signed commits, no force push or deletion, no bypass), private vulnerability reporting, the dependency graph, Dependabot alerts and security updates, approval of workflow runs for all outside contributors, wiki and projects switched off.

## 2026-12-20: a service user of its own

- **(Kris) Moved from `svc-web` to a dedicated `svc-v6` user.** The first deployment put the container next to the other web services, which share a user with a database. This service takes input from strangers and opens connections on their behalf, so it is the likeliest of them to be attacked; under its own user and subuid range a container escape reaches nothing but itself. This replaces the `svc-web` default recorded above.
- `podman-auto-update.timer` is enabled for `svc-v6`. It could not be under `svc-web`, where updates are deliberately manual; here nothing else shares the user, so new images from `main` are picked up automatically.
- `install -d -o` sets the owner of the last directory only. The parents it creates under the home directory stay root-owned and Podman refuses to start, hence the `chown -R` in the README.

## 2026-12-20: documentation without our own deployment in it

- **(Kris) The documentation must not use our own domain.** README, the Quadlet and the Caddy snippet now use `example.org` and plain `systemctl --user`; the server's wrapper commands, its Caddyfile path and its shared snippet are gone from the repository. The public instance is named once, as a link.
- The image name stays `ghcr.io/krisisnew/v6check`: that is where the image really is.
- Consequence: `deploy/` is a template. The values of the running instance (host names, the proxy's TLS setup) live only on the server.

## 2026-12-20: an icon

- **(Kris) The icon made for the directory listing becomes the site's favicon.** "v6" over the signal line, black, off-white and the one yellow. The letters are outlines taken from DejaVu Sans Mono Bold, so the file renders the same with or without that font installed.
- It was drawn here, not in the design system; if the design system later gets a mark for this service, that one replaces it.
- `img-src 'self'` joins the content security policy so the browser may load it. Nothing else in the policy changes.

