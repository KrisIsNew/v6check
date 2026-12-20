//! Validation and normalisation of the domain name supplied by a client.

use hickory_resolver::proto::rr::Name;

/// Longest presentation form of a domain name, without the trailing dot.
const MAX_NAME_LEN: usize = 253;

#[derive(Debug, PartialEq, Eq)]
pub enum DomainError {
    Empty,
    TooLong,
    IpLiteral,
    SingleLabel,
    InvalidLabel,
}

impl DomainError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Empty => "domain missing",
            Self::TooLong => "domain too long",
            Self::IpLiteral => "IP addresses are not accepted, only domain names",
            Self::SingleLabel => "domain needs at least two labels",
            Self::InvalidLabel => "domain contains an invalid label",
        }
    }
}

/// Turns user input into a lower-case ASCII (punycode) domain name without
/// a trailing dot. Anything that is not a plain public-looking host name is
/// rejected before a single DNS query is made.
pub fn normalise(input: &str) -> Result<String, DomainError> {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }
    if trimmed.len() > MAX_NAME_LEN * 4 {
        return Err(DomainError::TooLong);
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() || trimmed.contains([':', '[', ']']) {
        return Err(DomainError::IpLiteral);
    }

    let ascii = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        // Internationalised names are converted to punycode (IDNA).
        Name::from_utf8(trimmed)
            .map_err(|_| DomainError::InvalidLabel)?
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };

    if ascii.len() > MAX_NAME_LEN {
        return Err(DomainError::TooLong);
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainError::SingleLabel);
    }
    if !labels.iter().all(|label| valid_label(label)) {
        return Err(DomainError::InvalidLabel);
    }
    // A purely numeric top-level label would make the name look like an IPv4 address.
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(DomainError::IpLiteral);
    }
    Ok(ascii)
}

fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

/// Parent names of `domain`, starting with the domain itself and stopping
/// before the top-level domain: `a.b.example.org` yields `a.b.example.org`,
/// `b.example.org`, `example.org`.
pub fn candidates_for_zone(domain: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = domain;
    loop {
        if rest.split('.').count() < 2 {
            break;
        }
        out.push(rest);
        match rest.split_once('.') {
            Some((_, parent)) => rest = parent,
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_lowercases_plain_names() {
        assert_eq!(normalise(" Example.ORG. "), Ok("example.org".into()));
        assert_eq!(
            normalise("xn--hkyrky-ptac70bc.cz"),
            Ok("xn--hkyrky-ptac70bc.cz".into())
        );
    }

    #[test]
    fn converts_internationalised_names() {
        let name = normalise("háčkyčárky.cz").unwrap();
        assert!(name.starts_with("xn--"), "{name}");
        assert!(name.ends_with(".cz"));
    }

    #[test]
    fn rejects_ip_literals() {
        for input in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "2001:db8::1",
            "10.0.0.1.",
            "1.2.3.4",
        ] {
            assert_eq!(normalise(input), Err(DomainError::IpLiteral), "{input}");
        }
    }

    #[test]
    fn rejects_malformed_names() {
        assert_eq!(normalise(""), Err(DomainError::Empty));
        assert_eq!(normalise("localhost"), Err(DomainError::SingleLabel));
        for input in [
            "exa mple.org",
            "-bad.org",
            "bad-.org",
            "a..org",
            "under_score.org",
            "example.org/path",
            "user@example.org",
            "example.org?x=1",
        ] {
            assert_eq!(normalise(input), Err(DomainError::InvalidLabel), "{input}");
        }
        let long_label = format!("{}.org", "a".repeat(64));
        assert_eq!(normalise(&long_label), Err(DomainError::InvalidLabel));
        let long_name = format!("{}org", "a.".repeat(130));
        assert_eq!(normalise(&long_name), Err(DomainError::TooLong));
    }

    #[test]
    fn zone_candidates_stop_before_the_tld() {
        assert_eq!(
            candidates_for_zone("a.b.example.org"),
            vec!["a.b.example.org", "b.example.org", "example.org"]
        );
        assert_eq!(candidates_for_zone("example.org"), vec!["example.org"]);
    }
}
