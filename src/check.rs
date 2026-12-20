//! The readiness check itself: DNS lookups, guarded TCP probes and scoring.
//! Resolver and prober sit behind traits so the logic is testable offline.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};

use futures_util::future::join_all;
use serde::Serialize;

use crate::domain::candidates_for_zone;
use crate::net::is_probeable;

/// Upper bounds that keep one request from fanning out into many lookups
/// or connections, whatever the DNS answers say.
const MAX_HOSTS: usize = 8;
const MAX_PROBED_ADDRESSES: usize = 4;
const PROBE_PORTS: [u16; 2] = [443, 80];

#[derive(Debug)]
pub struct LookupFailed;

pub struct MxRecord {
    pub preference: u16,
    pub host: String,
}

/// DNS access. "No such record" is an empty answer, not an error.
pub trait Lookup: Send + Sync {
    fn aaaa(&self, name: &str) -> impl Future<Output = Result<Vec<Ipv6Addr>, LookupFailed>> + Send;
    fn a(&self, name: &str) -> impl Future<Output = Result<Vec<Ipv4Addr>, LookupFailed>> + Send;
    fn ns(&self, name: &str) -> impl Future<Output = Result<Vec<String>, LookupFailed>> + Send;
    fn mx(&self, name: &str) -> impl Future<Output = Result<Vec<MxRecord>, LookupFailed>> + Send;
    fn txt(&self, name: &str) -> impl Future<Output = Result<Vec<String>, LookupFailed>> + Send;
    fn ptr(&self, name: &str) -> impl Future<Output = Result<Vec<String>, LookupFailed>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Open,
    Refused,
    Timeout,
    Unreachable,
    /// The address is not a public one, so no connection was attempted.
    Skipped,
}

pub struct ProbeOutcome {
    pub status: ProbeStatus,
    pub millis: Option<u64>,
}

/// Opens (and immediately closes) a TCP connection. Nothing is ever sent.
pub trait Prober: Send + Sync {
    fn probe(&self, addr: Ipv6Addr, port: u16) -> impl Future<Output = ProbeOutcome> + Send;
    /// Whether this host has an IPv6 route to the Internet at all.
    fn has_ipv6(&self) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Partial,
    Fail,
    /// The check does not apply (no MX records) or could not be judged.
    None,
}

#[derive(Debug, Serialize)]
pub struct Probe {
    pub address: Ipv6Addr,
    pub port: u16,
    pub status: ProbeStatus,
    pub millis: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Web {
    pub status: Status,
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
    pub probes: Vec<Probe>,
}

#[derive(Debug, Serialize)]
pub struct Host {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preference: Option<u16>,
    pub aaaa: Vec<Ipv6Addr>,
}

#[derive(Debug, Serialize)]
pub struct Dns {
    pub status: Status,
    pub zone: Option<String>,
    pub nameservers: Vec<Host>,
}

#[derive(Debug, Serialize)]
pub struct Mail {
    pub status: Status,
    pub mx: Vec<Host>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub domain: String,
    pub checked_at: u64,
    pub score: u8,
    pub grade: char,
    /// False when the checker itself has no IPv6 route; reachability is
    /// then left out of the score instead of being reported as a failure.
    pub prober_has_ipv6: bool,
    pub web: Web,
    pub dns: Dns,
    pub mail: Mail,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CheckError {
    /// Every DNS query failed: the resolver is unavailable.
    Resolver,
    /// The name has no address, name server or mail records at all.
    NotFound,
}

pub async fn check<L: Lookup, P: Prober>(
    lookup: &L,
    prober: &P,
    domain: &str,
    now_unix: u64,
) -> Result<Report, CheckError> {
    let (aaaa, a, mx, zone) = tokio::join!(
        lookup.aaaa(domain),
        lookup.a(domain),
        lookup.mx(domain),
        find_zone(lookup, domain),
    );
    if aaaa.is_err() && a.is_err() && mx.is_err() && zone.is_err() {
        return Err(CheckError::Resolver);
    }
    let aaaa = aaaa.unwrap_or_default();
    let a = a.unwrap_or_default();
    let mut mx = mx.unwrap_or_default();
    let zone = zone.unwrap_or_default();
    if aaaa.is_empty() && a.is_empty() && mx.is_empty() && zone.is_none() {
        return Err(CheckError::NotFound);
    }

    // A "null MX" (RFC 7505) declares that the domain accepts no mail.
    mx.retain(|record| !record.host.is_empty() && record.host != ".");
    mx.sort_by(|x, y| {
        x.preference
            .cmp(&y.preference)
            .then_with(|| x.host.cmp(&y.host))
    });
    mx.truncate(MAX_HOSTS);

    let (zone_name, mut ns_names) = zone.unwrap_or_default();
    ns_names.sort();
    ns_names.truncate(MAX_HOSTS);

    let has_ipv6 = prober.has_ipv6();
    let (probes, nameservers, mx_hosts) = tokio::join!(
        probe_all(prober, &aaaa, has_ipv6),
        join_all(
            ns_names
                .into_iter()
                .map(|host| resolve_host(lookup, host, None))
        ),
        join_all(
            mx.into_iter()
                .map(|r| resolve_host(lookup, r.host, Some(r.preference)))
        ),
    );

    let reachable = probes.iter().any(|p| p.status == ProbeStatus::Open);
    let web_status = match (aaaa.is_empty(), reachable, has_ipv6) {
        (true, _, _) => Status::Fail,
        (false, true, _) => Status::Pass,
        (false, false, true) => Status::Partial,
        (false, false, false) => Status::None,
    };
    let dns_status = coverage(&nameservers).unwrap_or(Status::Fail);
    let mail_status = coverage(&mx_hosts).unwrap_or(Status::None);

    let mut earned = 0u32;
    let mut possible = 0u32;
    possible += 25;
    if !aaaa.is_empty() {
        earned += 25;
    }
    if has_ipv6 {
        possible += 25;
        if reachable {
            earned += 25;
        }
    }
    possible += 25;
    earned += points(dns_status);
    if mail_status != Status::None {
        possible += 25;
        earned += points(mail_status);
    }
    let score = (earned * 100 / possible) as u8;

    Ok(Report {
        domain: domain.to_owned(),
        checked_at: now_unix,
        score,
        grade: grade(score),
        prober_has_ipv6: has_ipv6,
        web: Web {
            status: web_status,
            a,
            aaaa,
            probes,
        },
        dns: Dns {
            status: dns_status,
            zone: (!zone_name.is_empty()).then_some(zone_name),
            nameservers,
        },
        mail: Mail {
            status: mail_status,
            mx: mx_hosts,
        },
    })
}

impl Report {
    /// Plain-text rendering for terminals: `curl '.../check?domain=x&format=text'`.
    pub fn to_text(&self) -> String {
        use std::fmt::Write;

        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}  grade {}  score {}/100",
            self.domain, self.grade, self.score
        );

        let _ = writeln!(out, "\nwebsite: {}", self.web.status.label());
        let _ = writeln!(out, "  AAAA  {}", list(&self.web.aaaa));
        let _ = writeln!(out, "  A     {}", list(&self.web.a));
        for probe in &self.web.probes {
            let millis = probe
                .millis
                .map(|ms| format!(", {ms} ms"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  [{}]:{}  {}{millis}",
                probe.address,
                probe.port,
                probe.status.label()
            );
        }
        if !self.prober_has_ipv6 {
            let _ = writeln!(out, "  checker has no IPv6 route, reachability not tested");
        }

        let _ = writeln!(out, "\nname servers: {}", self.dns.status.label());
        for ns in &self.dns.nameservers {
            let _ = writeln!(out, "  {}  {}", ns.host, list(&ns.aaaa));
        }

        let _ = writeln!(out, "\nmail: {}", self.mail.status.label());
        for mx in &self.mail.mx {
            let _ = writeln!(out, "  {}  {}", mx.host, list(&mx.aaaa));
        }
        out
    }
}

fn list<T: ToString>(items: &[T]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "ready",
            Self::Partial => "partly",
            Self::Fail => "not ready",
            Self::None => "not applicable",
        }
    }
}

impl ProbeStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Refused => "refused",
            Self::Timeout => "timed out",
            Self::Unreachable => "unreachable",
            Self::Skipped => "not a public address, not tested",
        }
    }
}

/// Finds the closest enclosing zone by asking for NS records up the tree.
async fn find_zone<L: Lookup>(
    lookup: &L,
    domain: &str,
) -> Result<Option<(String, Vec<String>)>, LookupFailed> {
    for candidate in candidates_for_zone(domain) {
        let ns = lookup.ns(candidate).await?;
        if !ns.is_empty() {
            return Ok(Some((candidate.to_owned(), ns)));
        }
    }
    Ok(None)
}

async fn resolve_host<L: Lookup>(lookup: &L, host: String, preference: Option<u16>) -> Host {
    let aaaa = lookup.aaaa(&host).await.unwrap_or_default();
    Host {
        host,
        preference,
        aaaa,
    }
}

async fn probe_all<P: Prober>(prober: &P, addresses: &[Ipv6Addr], has_ipv6: bool) -> Vec<Probe> {
    let targets = addresses
        .iter()
        .take(MAX_PROBED_ADDRESSES)
        .flat_map(|addr| PROBE_PORTS.map(|port| (*addr, port)));
    join_all(targets.map(|(address, port)| async move {
        let outcome = if !is_probeable(address) {
            ProbeOutcome {
                status: ProbeStatus::Skipped,
                millis: None,
            }
        } else if !has_ipv6 {
            ProbeOutcome {
                status: ProbeStatus::Unreachable,
                millis: None,
            }
        } else {
            prober.probe(address, port).await
        };
        Probe {
            address,
            port,
            status: outcome.status,
            millis: outcome.millis,
        }
    }))
    .await
}

/// `None` when there are no hosts to judge.
fn coverage(hosts: &[Host]) -> Option<Status> {
    if hosts.is_empty() {
        return None;
    }
    let with_v6 = hosts.iter().filter(|h| !h.aaaa.is_empty()).count();
    Some(if with_v6 == hosts.len() {
        Status::Pass
    } else if with_v6 > 0 {
        Status::Partial
    } else {
        Status::Fail
    })
}

fn points(status: Status) -> u32 {
    match status {
        Status::Pass => 25,
        Status::Partial => 15,
        Status::Fail | Status::None => 0,
    }
}

fn grade(score: u8) -> char {
    match score {
        90..=u8::MAX => 'A',
        75..=89 => 'B',
        50..=74 => 'C',
        25..=49 => 'D',
        _ => 'F',
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct FakeDns {
        pub aaaa: HashMap<&'static str, Vec<&'static str>>,
        pub a: HashMap<&'static str, Vec<&'static str>>,
        pub ns: HashMap<&'static str, Vec<&'static str>>,
        pub mx: HashMap<&'static str, Vec<(u16, &'static str)>>,
        pub txt: HashMap<&'static str, Vec<&'static str>>,
        pub ptr: HashMap<&'static str, Vec<&'static str>>,
        pub asked: Mutex<Vec<String>>,
        pub broken: bool,
    }

    impl FakeDns {
        fn answer<T>(&self, value: Vec<T>) -> Result<Vec<T>, LookupFailed> {
            if self.broken {
                Err(LookupFailed)
            } else {
                Ok(value)
            }
        }
    }

    impl Lookup for FakeDns {
        async fn aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, LookupFailed> {
            let found = self.aaaa.get(name).cloned().unwrap_or_default();
            self.answer(found.iter().map(|s| s.parse().unwrap()).collect())
        }
        async fn a(&self, name: &str) -> Result<Vec<Ipv4Addr>, LookupFailed> {
            let found = self.a.get(name).cloned().unwrap_or_default();
            self.answer(found.iter().map(|s| s.parse().unwrap()).collect())
        }
        async fn ns(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
            let found = self.ns.get(name).cloned().unwrap_or_default();
            self.answer(found.iter().map(|s| s.to_string()).collect())
        }
        async fn mx(&self, name: &str) -> Result<Vec<MxRecord>, LookupFailed> {
            let found = self.mx.get(name).cloned().unwrap_or_default();
            self.answer(
                found
                    .iter()
                    .map(|(preference, host)| MxRecord {
                        preference: *preference,
                        host: host.to_string(),
                    })
                    .collect(),
            )
        }
        async fn txt(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
            self.names(&self.txt, name)
        }
        async fn ptr(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
            self.names(&self.ptr, name)
        }
    }

    impl FakeDns {
        fn names(
            &self,
            map: &HashMap<&'static str, Vec<&'static str>>,
            name: &str,
        ) -> Result<Vec<String>, LookupFailed> {
            self.asked.lock().unwrap().push(name.to_owned());
            let found = map.get(name).cloned().unwrap_or_default();
            self.answer(found.iter().map(|s| s.to_string()).collect())
        }
    }

    struct FakeProber {
        open: Vec<(&'static str, u16)>,
        has_ipv6: bool,
        attempted: Mutex<Vec<(Ipv6Addr, u16)>>,
    }

    impl FakeProber {
        fn new(open: Vec<(&'static str, u16)>) -> Self {
            Self {
                open,
                has_ipv6: true,
                attempted: Mutex::new(Vec::new()),
            }
        }
    }

    impl Prober for FakeProber {
        async fn probe(&self, addr: Ipv6Addr, port: u16) -> ProbeOutcome {
            self.attempted.lock().unwrap().push((addr, port));
            let open = self
                .open
                .iter()
                .any(|(a, p)| a.parse::<Ipv6Addr>().unwrap() == addr && *p == port);
            ProbeOutcome {
                status: if open {
                    ProbeStatus::Open
                } else {
                    ProbeStatus::Refused
                },
                millis: open.then_some(7),
            }
        }
        fn has_ipv6(&self) -> bool {
            self.has_ipv6
        }
    }

    fn dual_stack() -> FakeDns {
        FakeDns {
            aaaa: HashMap::from([
                ("example.org", vec!["2a03:3b40:fe:1cb::1"]),
                ("ns1.example.net", vec!["2a03:3b40::53"]),
                ("ns2.example.net", vec!["2a03:3b41::53"]),
                ("mail.example.org", vec!["2a03:3b40:fe:1cb::25"]),
            ]),
            a: HashMap::from([("example.org", vec!["192.0.2.10"])]),
            ns: HashMap::from([("example.org", vec!["ns2.example.net", "ns1.example.net"])]),
            mx: HashMap::from([("example.org", vec![(10, "mail.example.org")])]),
            ..FakeDns::default()
        }
    }

    #[tokio::test]
    async fn fully_ready_domain_scores_100() {
        let prober = FakeProber::new(vec![("2a03:3b40:fe:1cb::1", 443)]);
        let report = check(&dual_stack(), &prober, "example.org", 1)
            .await
            .unwrap();
        assert_eq!((report.score, report.grade), (100, 'A'));
        assert_eq!(report.web.status, Status::Pass);
        assert_eq!(report.dns.status, Status::Pass);
        assert_eq!(report.mail.status, Status::Pass);
        assert_eq!(report.dns.zone.as_deref(), Some("example.org"));
        assert_eq!(report.dns.nameservers[0].host, "ns1.example.net");
    }

    #[tokio::test]
    async fn ipv4_only_domain_fails() {
        let dns = FakeDns {
            a: HashMap::from([("legacy.example", vec!["192.0.2.1"])]),
            ns: HashMap::from([("legacy.example", vec!["ns.legacy.example"])]),
            mx: HashMap::from([("legacy.example", vec![(10, "mx.legacy.example")])]),
            ..FakeDns::default()
        };
        let prober = FakeProber::new(vec![]);
        let report = check(&dns, &prober, "legacy.example", 1).await.unwrap();
        assert_eq!((report.score, report.grade), (0, 'F'));
        assert_eq!(report.web.status, Status::Fail);
        assert!(prober.attempted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn internal_addresses_are_never_probed() {
        let mut dns = dual_stack();
        dns.aaaa.insert(
            "example.org",
            vec![
                "::1",
                "fd00::1",
                "fe80::1",
                "::ffff:10.0.0.1",
                "2002:7f00:1::1",
            ],
        );
        let prober = FakeProber::new(vec![]);
        let report = check(&dns, &prober, "example.org", 1).await.unwrap();
        assert!(prober.attempted.lock().unwrap().is_empty());
        assert!(
            report
                .web
                .probes
                .iter()
                .all(|p| p.status == ProbeStatus::Skipped)
        );
        assert_eq!(report.web.status, Status::Partial);
    }

    #[tokio::test]
    async fn fan_out_is_capped() {
        let mut dns = dual_stack();
        dns.aaaa.insert(
            "example.org",
            vec![
                "2a00::1", "2a00::2", "2a00::3", "2a00::4", "2a00::5", "2a00::6",
            ],
        );
        let prober = FakeProber::new(vec![]);
        check(&dns, &prober, "example.org", 1).await.unwrap();
        assert_eq!(
            prober.attempted.lock().unwrap().len(),
            MAX_PROBED_ADDRESSES * PROBE_PORTS.len()
        );
    }

    #[tokio::test]
    async fn subdomain_uses_the_parent_zone_and_skips_mail() {
        let mut dns = dual_stack();
        dns.aaaa
            .insert("www.example.org", vec!["2a03:3b40:fe:1cb::1"]);
        let prober = FakeProber::new(vec![("2a03:3b40:fe:1cb::1", 80)]);
        let report = check(&dns, &prober, "www.example.org", 1).await.unwrap();
        assert_eq!(report.dns.zone.as_deref(), Some("example.org"));
        assert_eq!(report.mail.status, Status::None);
        assert_eq!(
            report.score, 100,
            "mail is left out of the total when there is no MX"
        );
    }

    #[tokio::test]
    async fn null_mx_counts_as_no_mail() {
        let mut dns = dual_stack();
        dns.mx.insert("example.org", vec![(0, ".")]);
        let prober = FakeProber::new(vec![("2a03:3b40:fe:1cb::1", 443)]);
        let report = check(&dns, &prober, "example.org", 1).await.unwrap();
        assert_eq!(report.mail.status, Status::None);
        assert!(report.mail.mx.is_empty());
    }

    #[tokio::test]
    async fn partial_coverage_scores_between() {
        let mut dns = dual_stack();
        dns.aaaa.remove("ns2.example.net");
        let prober = FakeProber::new(vec![("2a03:3b40:fe:1cb::1", 443)]);
        let report = check(&dns, &prober, "example.org", 1).await.unwrap();
        assert_eq!(report.dns.status, Status::Partial);
        assert_eq!((report.score, report.grade), (90, 'A'));
    }

    #[tokio::test]
    async fn checker_without_ipv6_does_not_blame_the_domain() {
        let mut prober = FakeProber::new(vec![]);
        prober.has_ipv6 = false;
        let report = check(&dual_stack(), &prober, "example.org", 1)
            .await
            .unwrap();
        assert!(!report.prober_has_ipv6);
        assert_eq!(report.web.status, Status::None);
        assert_eq!(report.score, 100);
        assert!(prober.attempted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_domain_and_dead_resolver_are_distinct_errors() {
        let prober = FakeProber::new(vec![]);
        let missing = check(&FakeDns::default(), &prober, "nope.example", 1).await;
        assert_eq!(missing.unwrap_err(), CheckError::NotFound);
        let dead = FakeDns {
            broken: true,
            ..FakeDns::default()
        };
        assert_eq!(
            check(&dead, &prober, "example.org", 1).await.unwrap_err(),
            CheckError::Resolver
        );
    }

    #[tokio::test]
    async fn text_rendering_is_stable() {
        let prober = FakeProber::new(vec![("2a03:3b40:fe:1cb::1", 443)]);
        let report = check(&dual_stack(), &prober, "example.org", 1)
            .await
            .unwrap();
        let expected = "\
example.org  grade A  score 100/100

website: ready
  AAAA  2a03:3b40:fe:1cb::1
  A     192.0.2.10
  [2a03:3b40:fe:1cb::1]:443  open, 7 ms
  [2a03:3b40:fe:1cb::1]:80  refused

name servers: ready
  ns1.example.net  2a03:3b40::53
  ns2.example.net  2a03:3b41::53

mail: ready
  mail.example.org  2a03:3b40:fe:1cb::25
";
        assert_eq!(report.to_text(), expected);
    }
}
