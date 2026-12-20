//! Address classification: which IPv6 addresses the service is willing to
//! open a connection to. This is the guard against server-side request
//! forgery; DNS answers are attacker-controlled input.

use std::net::Ipv6Addr;

/// True only for addresses in the global unicast range `2000::/3` that do
/// not belong to a special-purpose block. Loopback, link-local, unique-local,
/// multicast and IPv4-mapped addresses all fall outside `2000::/3`.
pub fn is_probeable(addr: Ipv6Addr) -> bool {
    let s = addr.segments();
    if s[0] & 0xe000 != 0x2000 {
        return false;
    }
    let special = (s[0] == 0x2001 && s[1] == 0x0db8) // documentation, RFC 3849
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0) // documentation, RFC 9637
        || (s[0] == 0x2001 && s[1] == 0) // Teredo
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0) // benchmarking
        || (s[0] == 0x2001 && s[1] & 0xfff0 == 0x0010) // ORCHID
        || (s[0] == 0x2001 && s[1] & 0xfff0 == 0x0020) // ORCHIDv2
        || s[0] == 0x2002; // 6to4, embeds an arbitrary IPv4 address
    !special
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probeable(text: &str) -> bool {
        is_probeable(text.parse().unwrap())
    }

    #[test]
    fn allows_ordinary_global_addresses() {
        for addr in [
            "2a03:3b40:fe:1cb::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(probeable(addr), "{addr}");
        }
    }

    #[test]
    fn refuses_internal_and_special_addresses() {
        for addr in [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2002:7f00:1::1",
            "2002:c0a8:1::1",
        ] {
            assert!(!probeable(addr), "{addr}");
        }
    }
}
