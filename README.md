# v6check

A small HTTP service that answers one question: is this domain ready for IPv6?
It looks at the website, the name servers and the mail servers, and returns a
score with the evidence behind it. One static Rust binary, about 1.5 MB, in a
`scratch` container.

## What it checks

| Area | Check | Points |
|---|---|---|
| Website | the domain has an AAAA record | 25 |
| Website | TCP 443 or 80 answers on one of those addresses | 25 |
| Name servers | every NS of the enclosing zone has an AAAA record (some: 15) | 25 |
| Mail | every MX has an AAAA record (some: 15) | 25 |

A domain without MX records (or with a null MX) is scored without the mail
row. When the checker itself has no IPv6 route, reachability is left out
instead of being reported as a failure. Grades: A from 90, B from 75, C from
50, D from 25, otherwise F.

## API

    GET /api/v1/check?domain=example.org

```json
{
  "domain": "example.org",
  "checked_at": 1797776057,
  "score": 100,
  "grade": "A",
  "prober_has_ipv6": true,
  "web": {
    "status": "pass",
    "a": ["192.0.2.10"],
    "aaaa": ["2001:db8::10"],
    "probes": [{ "address": "2001:db8::10", "port": 443, "status": "open", "millis": 12 }]
  },
  "dns": {
    "status": "pass",
    "zone": "example.org",
    "nameservers": [{ "host": "ns1.example.net", "aaaa": ["2001:db8::53"] }]
  },
  "mail": {
    "status": "pass",
    "mx": [{ "host": "mail.example.org", "preference": 10, "aaaa": ["2001:db8::25"] }]
  }
}
```

`status` is `pass`, `partial`, `fail` or `none` (not applicable). A probe is
`open`, `refused`, `timeout`, `unreachable` or `skipped`.

Add `&format=text` for a plain-text report in a terminal:

    curl 'https://v6.krisisnew.xyz/api/v1/check?domain=example.org&format=text'

Errors are always JSON, `{"error": "..."}`: 400 invalid domain, 404 not in DNS,
429 rate limit, 502 resolver unavailable, 503 busy, 504 timed out.

`GET /` serves a one-page form over the same API; `GET /healthz` returns `ok`.

## Security model

The service takes a name from a stranger and then talks to the network, so
the limits are the point of the design.

- **Input.** Host names only: lower-cased, IDNA-converted, validated label by
  label. IP literals, single labels, paths, ports and credentials are refused
  before any DNS query.
- **No request forgery.** DNS answers are untrusted. A connection is opened
  only to an address inside `2000::/3` that is not in a special-purpose block
  (documentation, Teredo, 6to4, ORCHID, benchmarking). Loopback, link-local,
  unique-local, multicast and IPv4-mapped addresses are never contacted; they
  show up as `skipped`. The port is fixed to 443 and 80.
- **Nothing is sent.** A probe is a TCP handshake that is closed at once. No
  TLS, no HTTP, no banner reading; mail and name servers are judged from DNS
  alone and are never connected to.
- **Bounded fan-out.** At most 4 addresses probed, 8 name servers and 8 MX
  hosts resolved per check; 3 s per probe, 12 s per check, 16 checks at once.
- **Rate limit.** A burst of 10 checks per client, then one every 6 seconds.
  IPv6 clients are counted per /64. Results are cached for 60 seconds, so
  repeated requests for one domain cause no repeated traffic to it.
- **No state.** Nothing is written to disk and requested domains are not
  logged. The container runs read-only, as a non-root user, with every
  capability dropped.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `V6CHECK_LISTEN` | `0.0.0.0:8080` | listen address |
| `V6CHECK_TRUST_FORWARDED` | unset | `true` reads the client address from the right-most `X-Forwarded-For` entry; only behind a proxy that overwrites the header |

DNS resolvers come from `/etc/resolv.conf`.

## Development

    cargo test
    cargo clippy --all-targets -- -D warnings
    V6CHECK_LISTEN=127.0.0.1:8080 cargo run

The tests need no network: the check logic runs against fakes, and the
resolver is exercised against a DNS server started on a loopback port.

## Image

    podman build -t v6check .
    podman run --rm --read-only --cap-drop=ALL -p 127.0.0.1:8092:8080 v6check

## Deploy

1. A push to `main` runs the tests and `cargo audit`, then builds and pushes
   `ghcr.io/krisisnew/v6check:latest` and `:sha-<commit>`.
2. Quadlet: `deploy/v6check.container` goes to
   `/home/svc-web/.config/containers/systemd/`.

       svcctl svc-web daemon-reload
       svcctl svc-web start v6check.service
       curl -s 'http://127.0.0.1:8092/api/v1/check?domain=example.org'

3. Caddy: `deploy/Caddyfile.snippet` goes into `/home/svc-edge/Caddyfile`, then reload.
4. DNS: `v6.krisisnew.xyz` with the same A and AAAA as the apex.

The container must have an IPv6 route of its own. If the log says
`no IPv6 route from this host`, the reports carry `"prober_has_ipv6": false`
and reachability is not tested; fix the container network rather than the
service.

Later versions arrive through `podman auto-update`.

## Licence

MIT, see `LICENSE`.
