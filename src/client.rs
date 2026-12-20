//! "Who am I": what the service can tell a visitor about the address they
//! connected from. The address itself is analysed locally; the network
//! operator comes from Team Cymru's IP-to-ASN mapping, queried over DNS.

use std::net::IpAddr;

use serde::Serialize;

use crate::addr::{self, AddressInfo, Kind};
use crate::check::Lookup;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Network {
    pub asn: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WhoAmI {
    #[serde(flatten)]
    pub address: AddressInfo,
    /// Reverse DNS name of the address, if it has one.
    pub ptr: Option<String>,
    /// The network that announces the address; `None` when unknown or
    /// when operator lookups are switched off.
    pub network: Option<Network>,
    /// Set when the address looks like a tunnel or a transition mechanism
    /// rather than native connectivity.
    pub tunnel: Option<&'static str>,
    /// False when the lookups timed out and only the address was analysed.
    pub complete: bool,
}

impl WhoAmI {
    /// What can be said without any lookup.
    pub fn bare(address: AddressInfo) -> Self {
        Self {
            tunnel: transition(address.kind),
            address,
            ptr: None,
            network: None,
            complete: false,
        }
    }
}

/// The DNS name that maps an address to its origin AS. Only the enclosing
/// /48 or /24 is sent, never the full client address.
pub fn origin_query(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("0.{}.{}.{}.origin.asn.cymru.com", o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => format!("{}.origin6.asn.cymru.com", addr::reversed_nibbles(v6, 12)),
    }
}

/// Parses `"24971 | 2a03:3b40::/32 | CZ | ripencc | 2013-05-22"`.
pub fn parse_origin(txt: &str) -> Option<Network> {
    let mut fields = txt.split('|').map(str::trim);
    // A prefix announced by several networks lists them all; take the first.
    let asn = fields.next()?.split_whitespace().next()?.parse().ok()?;
    let mut next = || {
        fields
            .next()
            .filter(|field| !field.is_empty())
            .map(str::to_owned)
    };
    Some(Network {
        asn,
        name: None,
        prefix: next(),
        country: next(),
        registry: next(),
    })
}

/// Parses `"24971 | CZ | ripencc | 2002-03-05 | MASTER-AS, CZ"`.
pub fn parse_as_name(txt: &str) -> Option<String> {
    let name = txt.split('|').nth(4)?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Networks whose customers are, more often than not, behind a tunnel.
fn tunnel_operator(asn: u32) -> Option<&'static str> {
    match asn {
        6939 => Some("Hurricane Electric: often a tunnelbroker.net IPv6-in-IPv4 tunnel"),
        13335 => Some("Cloudflare: probably WARP or another proxy, not your access network"),
        _ => None,
    }
}

fn transition(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::SixToFour => Some("6to4: IPv6 tunnelled over IPv4 through a public relay"),
        Kind::Teredo => Some("Teredo: IPv6 tunnelled over UDP through a relay"),
        Kind::Nat64 => Some("NAT64: an IPv4 address translated into IPv6"),
        _ => None,
    }
}

pub async fn whoami<L: Lookup>(lookup: &L, ip: IpAddr, operator_lookup: bool) -> WhoAmI {
    let address = addr::describe(ip);
    if !address.public {
        // Nothing on the Internet knows anything about a private address.
        return WhoAmI {
            complete: true,
            ..WhoAmI::bare(address)
        };
    }
    let ip = address.address;

    let (ptr, network) = tokio::join!(lookup.ptr(&address.reverse_name), async {
        if !operator_lookup {
            return None;
        }
        let origin = lookup.txt(&origin_query(ip)).await.ok()?;
        let mut network = origin.iter().find_map(|txt| parse_origin(txt))?;
        let names = lookup
            .txt(&format!("AS{}.asn.cymru.com", network.asn))
            .await
            .unwrap_or_default();
        network.name = names.iter().find_map(|txt| parse_as_name(txt));
        Some(network)
    });

    let tunnel =
        transition(address.kind).or_else(|| network.as_ref().and_then(|n| tunnel_operator(n.asn)));
    WhoAmI {
        address,
        ptr: ptr.ok().and_then(|names| names.into_iter().next()),
        network,
        tunnel,
        complete: true,
    }
}

impl WhoAmI {
    /// Plain-text rendering: `curl -6 '.../api/v1/whoami?format=text'`.
    pub fn to_text(&self) -> String {
        use std::fmt::Write;

        let mut out = String::new();
        let _ = writeln!(out, "{}  {}", self.address.address, self.address.family);
        if let Some(ptr) = &self.ptr {
            let _ = writeln!(out, "  reverse DNS  {ptr}");
        }
        if let Some(network) = &self.network {
            let name = network.name.as_deref().unwrap_or("unknown");
            let _ = writeln!(out, "  network      AS{} {name}", network.asn);
            if let Some(prefix) = &network.prefix {
                let _ = writeln!(out, "  prefix       {prefix}");
            }
        }
        if let Some(tunnel) = self.tunnel {
            let _ = writeln!(out, "  tunnel       {tunnel}");
        }
        if let Some(mac) = &self.address.mac {
            let _ = writeln!(out, "  hardware     {mac} (visible in the address, EUI-64)");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_queries_carry_only_the_prefix() {
        assert_eq!(
            origin_query("2a03:3b40:fe:1cb:dead:beef:1:2".parse().unwrap()),
            "e.f.0.0.0.4.b.3.3.0.a.2.origin6.asn.cymru.com"
        );
        assert_eq!(
            origin_query("198.51.100.77".parse().unwrap()),
            "0.100.51.198.origin.asn.cymru.com"
        );
    }

    #[test]
    fn parses_cymru_answers() {
        let network = parse_origin("24971 | 2a03:3b40::/32 | CZ | ripencc | 2013-05-22").unwrap();
        assert_eq!(network.asn, 24971);
        assert_eq!(network.prefix.as_deref(), Some("2a03:3b40::/32"));
        assert_eq!(network.country.as_deref(), Some("CZ"));
        assert_eq!(
            parse_origin("6939 1299 | 2001:470::/32 | US | arin |")
                .unwrap()
                .asn,
            6939
        );
        assert_eq!(parse_origin("NA | | |"), None);
        assert_eq!(parse_origin(""), None);

        assert_eq!(
            parse_as_name("24971 | CZ | ripencc | 2002-03-05 | MASTER-AS, CZ").as_deref(),
            Some("MASTER-AS, CZ")
        );
        assert_eq!(parse_as_name("garbage"), None);
    }

    use crate::check::tests::FakeDns;
    use std::collections::HashMap;

    const V6: &str = "2a03:3b40:fe:1cb::1";
    const V6_PTR: &str = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.c.1.0.e.f.0.0.0.4.b.3.3.0.a.2.ip6.arpa";
    const V6_ORIGIN: &str = "e.f.0.0.0.4.b.3.3.0.a.2.origin6.asn.cymru.com";

    fn dns() -> FakeDns {
        FakeDns {
            ptr: HashMap::from([(V6_PTR, vec!["host.example.net"])]),
            txt: HashMap::from([
                (
                    V6_ORIGIN,
                    vec!["24971 | 2a03:3b40::/32 | CZ | ripencc | 2013-05-22"],
                ),
                (
                    "AS24971.asn.cymru.com",
                    vec!["24971 | CZ | ripencc | 2002-03-05 | MASTER-AS, CZ"],
                ),
                (
                    "b.0.f.1.0.7.4.0.1.0.0.2.origin6.asn.cymru.com",
                    vec!["6939 | 2001:470::/32 | US | arin | 2001-05-15"],
                ),
            ]),
            ..FakeDns::default()
        }
    }

    #[tokio::test]
    async fn describes_a_native_ipv6_visitor() {
        let me = whoami(&dns(), V6.parse().unwrap(), true).await;
        assert_eq!(me.ptr.as_deref(), Some("host.example.net"));
        let network = me.network.unwrap();
        assert_eq!(
            (network.asn, network.name.as_deref()),
            (24971, Some("MASTER-AS, CZ"))
        );
        assert_eq!(me.tunnel, None);
    }

    #[tokio::test]
    async fn flags_tunnels_by_address_and_by_operator() {
        let broker = whoami(&dns(), "2001:470:1f0b::2".parse().unwrap(), true).await;
        assert!(broker.tunnel.unwrap().contains("tunnelbroker"));
        let six_to_four = whoami(&dns(), "2002:c000:204::1".parse().unwrap(), true).await;
        assert!(six_to_four.tunnel.unwrap().starts_with("6to4"));
    }

    #[tokio::test]
    async fn private_addresses_cause_no_lookups() {
        let dns = dns();
        for address in [
            "127.0.0.1",
            "10.0.0.5",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            let me = whoami(&dns, address.parse().unwrap(), true).await;
            assert!(me.network.is_none() && me.ptr.is_none(), "{address}");
        }
        assert!(dns.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn operator_lookup_can_be_switched_off() {
        let dns = dns();
        let me = whoami(&dns, V6.parse().unwrap(), false).await;
        assert!(me.network.is_none());
        assert_eq!(*dns.asked.lock().unwrap(), vec![V6_PTR.to_owned()]);
    }

    #[tokio::test]
    async fn text_rendering_is_stable() {
        let me = whoami(&dns(), V6.parse().unwrap(), true).await;
        let expected = "\
2a03:3b40:fe:1cb::1  ipv6
  reverse DNS  host.example.net
  network      AS24971 MASTER-AS, CZ
  prefix       2a03:3b40::/32
";
        assert_eq!(me.to_text(), expected);
    }
}
