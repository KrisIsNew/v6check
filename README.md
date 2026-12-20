# v6check

A small HTTP service about IPv6, with three tools behind one page and one API:

- **Your connection.** Does the visitor have working IPv6, does the browser
  prefer it, which network is it from, and is it native or a tunnel?
- **Domain.** Is a domain ready for IPv6: website, name servers and mail, as
  a score with the evidence behind it.
- **Address.** What an IPv6 or IPv4 address is, read off the address itself.

One static Rust binary, about 1.5 MB, in a `scratch` container. A public
instance runs at <https://v6.krisisnew.xyz>; the examples below use
`v6.example.org` for wherever you host your own.

## Your connection

The page asks the service three times: over the normal host name, which
offers both protocols, and over two host names that resolve over one protocol
only (`V6CHECK_IPV4_HOST`, `V6CHECK_IPV6_HOST`). Whichever answers shows what
works; the family of the first answer shows what the browser prefers. Without
the two extra host names the page reports only the protocol it arrived over.

    GET /api/v1/whoami

```json
{
  "address": "2001:db8:1:2:211:22ff:fe33:4455",
  "family": "ipv6",
  "kind": "global",
  "public": true,
  "expanded": "2001:0db8:0001:0002:0211:22ff:fe33:4455",
  "enclosing_prefix": "2001:db8:1::/48",
  "reverse_name": "5.5.4.4.3.3.e.f.f.f.2.2.1.1.2.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
  "interface_id": "eui64",
  "mac": "00:11:22:33:44:55",
  "ptr": "host.example.net",
  "network": { "asn": 64496, "name": "EXAMPLE-AS, CZ", "prefix": "2001:db8::/32", "country": "CZ", "registry": "ripencc" },
  "tunnel": null,
  "complete": true
}
```

- `network` is the origin AS of the address, from Team Cymru's IP-to-ASN
  service, asked over DNS. Only the enclosing /48 (or /24) is sent.
- `tunnel` is set for 6to4, Teredo and NAT64 addresses, and for networks
  whose users are mostly behind a tunnel or proxy (Hurricane Electric's
  tunnel broker, Cloudflare WARP). It is a hint, not proof.
- `interface_id` is `eui64`, `manual` or `opaque`. With `eui64` the address
  gives away the hardware address, shown in `mac`.
- `complete` is false when the lookups timed out and only the address was
  analysed.

`&format=text` works here too: `curl -6 https://v6.example.org/api/v1/whoami?format=text`.

`GET /api/v1/config` returns the two single-protocol host names for the page,
plus the version and the commit the running binary was built from.

## Address

    GET /api/v1/address?ip=2002:c000:204::1

Returns the first block of fields above for any address: kind (global,
link-local, unique local, 6to4, Teredo, NAT64, documentation and so on), the
expanded form, the enclosing prefix, the `ip6.arpa` name, an embedded IPv4
address and the interface identifier. No lookups are made.

## Domain: what it checks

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

    curl 'https://v6.example.org/api/v1/check?domain=example.org&format=text'

Errors are always JSON, `{"error": "..."}`: 400 invalid domain, 404 not in DNS,
429 rate limit, 502 resolver unavailable, 503 busy, 504 timed out.

`GET /` serves the page over the same API; `GET /healthz` returns `ok`.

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
- **Visitors.** `whoami` looks up only public addresses, sends a third party
  no more than the visitor's /48 or /24, and can run with operator lookups
  off. It has its own limit: a burst of 20, then one every 3 seconds.
- **No state.** Nothing is written to disk and neither domains nor visitor
  addresses are logged; answers live in memory for at most an hour. The container runs read-only, as a non-root user, with every
  capability dropped.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `V6CHECK_LISTEN` | `0.0.0.0:8080` | listen address |
| `V6CHECK_TRUST_FORWARDED` | unset | `true` reads the client address from the right-most `X-Forwarded-For` entry; only behind a proxy that overwrites the header |

| `V6CHECK_IPV4_HOST` | unset | host name with an A record only, for the connection test |
| `V6CHECK_IPV6_HOST` | unset | host name with an AAAA record only, for the connection test |
| `V6CHECK_OPERATOR_LOOKUP` | on | `off` stops the Team Cymru lookups; `network` is then always null |

DNS resolvers come from `/etc/resolv.conf`. The two host names are added to
the page's `connect-src`, so a proxy must pass the service's own
`Content-Security-Policy` through rather than replace it.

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

The published image is `ghcr.io/krisisnew/v6check:latest` (also
`:sha-<commit>`), rebuilt from every push to `main` after the tests and
`cargo audit` pass. The steps below run it under rootless Podman as a
systemd Quadlet behind a reverse proxy. Replace `example.org` throughout.

1. **DNS.** Three names for the same server:

   | Name | Records |
   |---|---|
   | `v6.example.org` | A and AAAA |
   | `v4only.example.org` | A only |
   | `v6only.example.org` | AAAA only |

   None of them may sit behind a CDN or any other proxy you do not run: the
   service has to see the visitor's own address, and the two single-protocol
   names have to stay single-protocol. All three need a certificate.

2. **A service user of its own**, so that a compromise of this container
   reaches nothing else. Pick a subuid range that no other user has:

       useradd --system --create-home --shell /usr/sbin/nologin svc-v6
       usermod --add-subuids 362144-427679 --add-subgids 362144-427679 svc-v6
       loginctl enable-linger svc-v6
       install -d -o svc-v6 -g svc-v6 /home/svc-v6/.config/containers/systemd
       chown -R svc-v6: /home/svc-v6/.config

3. **The Quadlet.** Copy `deploy/v6check.container` into that directory and
   set the two host names in it. Then, as the service user (for example in
   `machinectl shell svc-v6@`):

       systemctl --user daemon-reload
       systemctl --user start v6check.service
       systemctl --user enable --now podman-auto-update.timer
       curl -s 'http://127.0.0.1:8092/api/v1/check?domain=example.org'

   With the timer on, new images from `main` are picked up automatically.

4. **The reverse proxy.** `deploy/Caddyfile.snippet` is the Caddy version.
   Any proxy will do as long as it terminates TLS for all three names,
   overwrites `X-Forwarded-For` with the client's address (Caddy does by
   default) and passes the service's own `Content-Security-Policy` through.

The container must have an IPv6 route of its own. If the log says
`no IPv6 route from this host`, the reports carry `"prober_has_ipv6": false`
and reachability is not tested; fix the container network rather than the
service.

## Contributing

Issues and pull requests are welcome; `CONTRIBUTING.md` says how. Security
problems go through `SECURITY.md`, not a public issue.

## Licence

MIT, see `LICENSE`. Every instance links to its source and to the exact
commit it runs, in the page footer; if you host a modified copy, point those
links at your fork.
