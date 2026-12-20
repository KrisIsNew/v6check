//! Everything that can be read off an IP address without asking anyone:
//! what kind it is, whether a transition mechanism is in play, what the
//! interface identifier gives away.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Global,
    Unspecified,
    Loopback,
    LinkLocal,
    /// IPv4 private space (RFC 1918).
    Private,
    /// IPv4 shared address space behind carrier-grade NAT (RFC 6598).
    CarrierNat,
    UniqueLocal,
    SiteLocal,
    Multicast,
    Documentation,
    Benchmarking,
    Ipv4Mapped,
    Nat64,
    SixToFour,
    Teredo,
    Orchid,
    Discard,
    Reserved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceId {
    /// Derived from the hardware address; the same on every network.
    Eui64,
    /// A small number, set by hand or by a server-style DHCPv6 pool.
    Manual,
    /// Random or otherwise opaque (privacy or stable-privacy addresses).
    Opaque,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressInfo {
    pub address: IpAddr,
    pub family: &'static str,
    pub kind: Kind,
    /// True when the address is routable on the public Internet.
    pub public: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expanded: Option<String>,
    /// The enclosing /48 (IPv6) or /24 (IPv4).
    pub enclosing_prefix: String,
    pub reverse_name: String,
    /// IPv4 address carried inside a 6to4, Teredo, NAT64 or mapped address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_ipv4: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_id: Option<InterfaceId>,
    /// Hardware address recovered from an EUI-64 interface identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

pub fn describe(ip: IpAddr) -> AddressInfo {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            // A mapped address is an IPv4 connection seen through a v6 socket.
            Some(v4) => describe_v4(v4),
            None => describe_v6(v6),
        },
        IpAddr::V4(v4) => describe_v4(v4),
    }
}

fn describe_v4(ip: Ipv4Addr) -> AddressInfo {
    let o = ip.octets();
    let kind = if ip.is_unspecified() {
        Kind::Unspecified
    } else if ip.is_loopback() {
        Kind::Loopback
    } else if ip.is_private() {
        Kind::Private
    } else if o[0] == 100 && o[1] & 0xc0 == 64 {
        Kind::CarrierNat
    } else if ip.is_link_local() {
        Kind::LinkLocal
    } else if ip.is_documentation() {
        Kind::Documentation
    } else if o[0] == 198 && o[1] & 0xfe == 18 {
        Kind::Benchmarking
    } else if ip.is_multicast() {
        Kind::Multicast
    } else if o[0] == 0 || o[0] >= 240 || (o[0] == 192 && o[1] == 0 && o[2] == 0) {
        Kind::Reserved
    } else {
        Kind::Global
    };
    AddressInfo {
        address: IpAddr::V4(ip),
        family: "ipv4",
        kind,
        public: kind == Kind::Global,
        expanded: None,
        enclosing_prefix: format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
        reverse_name: reverse_name(IpAddr::V4(ip)),
        embedded_ipv4: None,
        interface_id: None,
        mac: None,
    }
}

fn describe_v6(ip: Ipv6Addr) -> AddressInfo {
    let s = ip.segments();
    let b = ip.octets();
    let low32 = Ipv4Addr::new(b[12], b[13], b[14], b[15]);

    let mut embedded_ipv4 = None;
    let kind = if ip.is_unspecified() {
        Kind::Unspecified
    } else if ip.is_loopback() {
        Kind::Loopback
    } else if s[..6] == [0, 0, 0, 0, 0, 0xffff] {
        embedded_ipv4 = Some(low32);
        Kind::Ipv4Mapped
    } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        embedded_ipv4 = Some(low32);
        Kind::Nat64
    } else if s[..4] == [0x100, 0, 0, 0] {
        Kind::Discard
    } else if s[0] & 0xffc0 == 0xfe80 {
        Kind::LinkLocal
    } else if s[0] & 0xffc0 == 0xfec0 {
        Kind::SiteLocal
    } else if s[0] & 0xfe00 == 0xfc00 {
        Kind::UniqueLocal
    } else if s[0] & 0xff00 == 0xff00 {
        Kind::Multicast
    } else if (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] == 0x3fff && s[1] & 0xf000 == 0) {
        Kind::Documentation
    } else if s[0] == 0x2001 && s[1] == 0 {
        // Teredo stores the client's public IPv4 address with every bit flipped.
        embedded_ipv4 = Some(Ipv4Addr::new(!b[12], !b[13], !b[14], !b[15]));
        Kind::Teredo
    } else if s[0] == 0x2001 && s[1] == 2 && s[2] == 0 {
        Kind::Benchmarking
    } else if s[0] == 0x2001 && (s[1] & 0xfff0 == 0x10 || s[1] & 0xfff0 == 0x20) {
        Kind::Orchid
    } else if s[0] == 0x2002 {
        embedded_ipv4 = Some(Ipv4Addr::new(b[2], b[3], b[4], b[5]));
        Kind::SixToFour
    } else if s[0] & 0xe000 == 0x2000 {
        Kind::Global
    } else {
        Kind::Reserved
    };

    // Only ordinary unicast addresses have a 64-bit interface identifier.
    let has_iid = matches!(
        kind,
        Kind::Global | Kind::UniqueLocal | Kind::LinkLocal | Kind::SixToFour | Kind::Documentation
    );
    let (interface_id, mac) = if !has_iid {
        (None, None)
    } else if b[11] == 0xff && b[12] == 0xfe {
        // EUI-64: the MAC split in two around ff:fe, universal/local bit flipped.
        let mac = [b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]]
            .map(|octet| format!("{octet:02x}"))
            .join(":");
        (Some(InterfaceId::Eui64), Some(mac))
    } else if s[4] == 0 && s[5] == 0 && s[6] == 0 {
        (Some(InterfaceId::Manual), None)
    } else {
        (Some(InterfaceId::Opaque), None)
    };

    AddressInfo {
        address: IpAddr::V6(ip),
        family: "ipv6",
        kind,
        public: matches!(kind, Kind::Global | Kind::SixToFour | Kind::Teredo),
        expanded: Some(s.map(|segment| format!("{segment:04x}")).join(":")),
        enclosing_prefix: format!("{}/48", Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0)),
        reverse_name: reverse_name(IpAddr::V6(ip)),
        embedded_ipv4,
        interface_id,
        mac,
    }
}

/// The name under `in-addr.arpa` or `ip6.arpa` that holds the PTR record.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => format!("{}.ip6.arpa", reversed_nibbles(v6, 32)),
    }
}

/// The first `count` nibbles of an address, last first, dot-separated.
pub fn reversed_nibbles(ip: Ipv6Addr, count: usize) -> String {
    let hex: Vec<char> = ip
        .octets()
        .iter()
        .flat_map(|b| [b >> 4, b & 0xf])
        .map(hex_digit)
        .collect();
    let nibbles: Vec<String> = hex[..count].iter().rev().map(char::to_string).collect();
    nibbles.join(".")
}

fn hex_digit(nibble: u8) -> char {
    char::from_digit(u32::from(nibble), 16).unwrap_or('0')
}

/// Parses what people paste: brackets, a zone index or a prefix length
/// around the address are tolerated and ignored.
pub fn parse(input: &str) -> Option<IpAddr> {
    let text = input.trim().trim_start_matches('[');
    let text = text.split(['/', '%', ']']).next()?;
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(text: &str) -> AddressInfo {
        describe(text.parse().unwrap())
    }

    #[test]
    fn classifies_ipv6_addresses() {
        for (address, kind) in [
            ("2a03:3b40:fe:1cb::1", Kind::Global),
            ("::", Kind::Unspecified),
            ("::1", Kind::Loopback),
            ("fe80::1", Kind::LinkLocal),
            ("fec0::1", Kind::SiteLocal),
            ("fd12:3456:789a::1", Kind::UniqueLocal),
            ("ff02::1", Kind::Multicast),
            ("2001:db8::1", Kind::Documentation),
            ("3fff:12::1", Kind::Documentation),
            ("2001:2::1", Kind::Benchmarking),
            ("2001:20::1", Kind::Orchid),
            ("100::1", Kind::Discard),
            ("4000::1", Kind::Reserved),
        ] {
            assert_eq!(info(address).kind, kind, "{address}");
        }
        assert!(info("2a03:3b40:fe:1cb::1").public);
        assert!(!info("fd12:3456:789a::1").public);
    }

    #[test]
    fn recovers_ipv4_from_transition_addresses() {
        let six_to_four = info("2002:c000:0204::1");
        assert_eq!(six_to_four.kind, Kind::SixToFour);
        assert_eq!(six_to_four.embedded_ipv4, Some(Ipv4Addr::new(192, 0, 2, 4)));

        // The example from RFC 4380, section 5.2.
        let teredo = info("2001:0:4136:e378:8000:63bf:3fff:fdd2");
        assert_eq!(teredo.kind, Kind::Teredo);
        assert_eq!(teredo.embedded_ipv4, Some(Ipv4Addr::new(192, 0, 2, 45)));

        let nat64 = info("64:ff9b::c000:221");
        assert_eq!(nat64.kind, Kind::Nat64);
        assert_eq!(nat64.embedded_ipv4, Some(Ipv4Addr::new(192, 0, 2, 33)));
    }

    #[test]
    fn mapped_addresses_are_reported_as_ipv4() {
        let mapped = info("::ffff:198.51.100.7");
        assert_eq!(mapped.family, "ipv4");
        assert_eq!(mapped.address, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn reads_the_interface_identifier() {
        let eui64 = info("2a03:3b40:fe:1cb:0211:22ff:fe33:4455");
        assert_eq!(eui64.interface_id, Some(InterfaceId::Eui64));
        assert_eq!(eui64.mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(
            info("2a03:3b40:fe:1cb::53").interface_id,
            Some(InterfaceId::Manual)
        );
        assert_eq!(
            info("2a03:3b40:fe:1cb:91c4:7e2a:1b0f:d3aa").interface_id,
            Some(InterfaceId::Opaque)
        );
        assert_eq!(info("ff02::1").interface_id, None);
    }

    #[test]
    fn classifies_ipv4_addresses() {
        for (address, kind) in [
            ("8.8.8.8", Kind::Global),
            ("10.1.2.3", Kind::Private),
            ("192.168.1.1", Kind::Private),
            ("100.64.0.1", Kind::CarrierNat),
            ("100.128.0.1", Kind::Global),
            ("127.0.0.1", Kind::Loopback),
            ("169.254.1.1", Kind::LinkLocal),
            ("192.0.2.1", Kind::Documentation),
            ("198.18.0.1", Kind::Benchmarking),
            ("224.0.0.1", Kind::Multicast),
            ("240.0.0.1", Kind::Reserved),
        ] {
            assert_eq!(info(address).kind, kind, "{address}");
        }
    }

    #[test]
    fn builds_names_and_networks() {
        let v6 = info("2001:db8::567:89ab");
        assert_eq!(
            v6.expanded.as_deref(),
            Some("2001:0db8:0000:0000:0000:0000:0567:89ab")
        );
        assert_eq!(
            v6.reverse_name,
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert_eq!(
            info("2a03:3b40:fe:1cb::1").enclosing_prefix,
            "2a03:3b40:fe::/48"
        );
        let v4 = info("192.0.2.77");
        assert_eq!(v4.reverse_name, "77.2.0.192.in-addr.arpa");
        assert_eq!(v4.enclosing_prefix, "192.0.2.0/24");
    }

    #[test]
    fn parses_pasted_forms() {
        let expected: IpAddr = "fe80::1".parse().unwrap();
        for input in [
            "fe80::1",
            " [fe80::1] ",
            "fe80::1%eth0",
            "fe80::1/64",
            "[fe80::1]:443",
        ] {
            assert_eq!(parse(input), Some(expected), "{input}");
        }
        assert_eq!(parse("example.org"), None);
        assert_eq!(parse(""), None);
    }
}
