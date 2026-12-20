//! Production implementations of the `Lookup` and `Prober` traits.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
use tokio::net::TcpStream;

use crate::check::{Lookup, LookupFailed, MxRecord, ProbeOutcome, ProbeStatus, Prober};

pub struct SystemDns {
    resolver: TokioResolver,
}

impl SystemDns {
    /// Uses the resolvers from `/etc/resolv.conf`.
    pub fn from_system() -> Result<Self, NetError> {
        let mut builder = TokioResolver::builder_tokio()?;
        let options = builder.options_mut();
        options.timeout = Duration::from_secs(3);
        options.attempts = 2;
        Ok(Self {
            resolver: builder.build()?,
        })
    }

    /// Uses one explicit UDP resolver; only the tests need this.
    #[cfg(test)]
    fn with_server(server: SocketAddr) -> Self {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;

        let mut connection = ConnectionConfig::udp();
        connection.port = server.port();
        let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
            server.ip(),
            true,
            vec![connection],
        )]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().timeout = Duration::from_millis(300);
        builder.options_mut().attempts = 1;
        Self {
            resolver: builder.build().expect("resolver"),
        }
    }

    async fn query<T>(
        &self,
        name: &str,
        record_type: RecordType,
        pick: impl Fn(&RData) -> Option<T>,
    ) -> Result<Vec<T>, LookupFailed> {
        // The trailing dot makes the name absolute, so search domains never apply.
        match self.resolver.lookup(format!("{name}."), record_type).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| pick(&record.data))
                .collect()),
            Err(error) if error.is_no_records_found() || error.is_nx_domain() => Ok(Vec::new()),
            Err(_) => Err(LookupFailed),
        }
    }
}

fn host(name: &impl ToString) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

fn text(strings: &[Box<[u8]>]) -> String {
    strings
        .iter()
        .map(|part| String::from_utf8_lossy(part))
        .collect()
}

impl Lookup for SystemDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
        self.query(name, RecordType::TXT, |data| match data {
            RData::TXT(txt) => Some(text(&txt.txt_data)),
            _ => None,
        })
        .await
    }

    async fn ptr(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
        self.query(name, RecordType::PTR, |data| match data {
            RData::PTR(ptr) => Some(host(&ptr.0)),
            _ => None,
        })
        .await
    }

    async fn aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, LookupFailed> {
        self.query(name, RecordType::AAAA, |data| match data {
            RData::AAAA(aaaa) => Some(aaaa.0),
            _ => None,
        })
        .await
    }

    async fn a(&self, name: &str) -> Result<Vec<Ipv4Addr>, LookupFailed> {
        self.query(name, RecordType::A, |data| match data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .await
    }

    async fn ns(&self, name: &str) -> Result<Vec<String>, LookupFailed> {
        self.query(name, RecordType::NS, |data| match data {
            RData::NS(ns) => Some(host(&ns.0)),
            _ => None,
        })
        .await
    }

    async fn mx(&self, name: &str) -> Result<Vec<MxRecord>, LookupFailed> {
        self.query(name, RecordType::MX, |data| match data {
            RData::MX(mx) => Some(MxRecord {
                preference: mx.preference,
                host: host(&mx.exchange),
            }),
            _ => None,
        })
        .await
    }
}

pub struct TcpProber {
    timeout: Duration,
    has_ipv6: bool,
}

impl TcpProber {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            has_ipv6: detect_ipv6_route(),
        }
    }
}

/// Connecting a UDP socket sends nothing; it only asks the kernel for a
/// route, which fails when the host has no global IPv6 connectivity.
fn detect_ipv6_route() -> bool {
    let target = SocketAddr::from((
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        53,
    ));
    UdpSocket::bind("[::]:0")
        .and_then(|socket| {
            socket.connect(target)?;
            socket.local_addr()
        })
        .is_ok_and(|local| match local {
            SocketAddr::V6(v6) => crate::net::is_probeable(*v6.ip()),
            SocketAddr::V4(_) => false,
        })
}

impl Prober for TcpProber {
    async fn probe(&self, addr: Ipv6Addr, port: u16) -> ProbeOutcome {
        let started = Instant::now();
        let target = SocketAddrV6::new(addr, port, 0, 0);
        let status = match tokio::time::timeout(self.timeout, TcpStream::connect(target)).await {
            Ok(Ok(_stream)) => ProbeStatus::Open,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                ProbeStatus::Refused
            }
            Ok(Err(_)) => ProbeStatus::Unreachable,
            Err(_) => ProbeStatus::Timeout,
        };
        let millis = (status == ProbeStatus::Open).then(|| started.elapsed().as_millis() as u64);
        ProbeOutcome { status, millis }
    }

    fn has_ipv6(&self) -> bool {
        self.has_ipv6
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::{Message, OpCode, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{A, AAAA, MX, NS, PTR, TXT};
    use hickory_resolver::proto::rr::{Name, Record};

    /// A one-zone authoritative server on a loopback UDP port.
    async fn fake_dns() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = query.name().clone();
                let fqdn = |text: &str| Name::from_ascii(text).unwrap();
                let rdata: Vec<RData> = match (name.to_ascii().as_str(), query.query_type()) {
                    ("example.org.", RecordType::AAAA) => {
                        vec![RData::AAAA(AAAA("2a03:3b40:fe:1cb::1".parse().unwrap()))]
                    }
                    ("example.org.", RecordType::A) => {
                        vec![RData::A(A("192.0.2.10".parse().unwrap()))]
                    }
                    ("example.org.", RecordType::NS) => vec![
                        RData::NS(NS(fqdn("NS1.Example.net."))),
                        RData::NS(NS(fqdn("ns2.example.net."))),
                    ],
                    ("example.org.", RecordType::MX) => {
                        vec![RData::MX(MX::new(10, fqdn("mail.example.org.")))]
                    }
                    ("example.org.", RecordType::TXT) => {
                        let parts: Vec<&[u8]> =
                            vec![b"24971 | 2a03:3b40::/32 ", b"| CZ | ripencc |"];
                        vec![RData::TXT(TXT::try_new(parts.into_iter()).unwrap())]
                    }
                    ("1.2.0.192.in-addr.arpa.", RecordType::PTR) => {
                        vec![RData::PTR(PTR(fqdn("Host.Example.net.")))]
                    }
                    _ => Vec::new(),
                };
                let known = !rdata.is_empty();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.recursion_desired = true;
                response.metadata.recursion_available = true;
                if !known {
                    response.metadata.response_code = ResponseCode::NXDomain;
                }
                response.add_query(query);
                response.add_answers(
                    rdata
                        .into_iter()
                        .map(|data| Record::from_rdata(name.clone(), 60, data)),
                );
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn reads_every_record_type_from_a_real_dns_exchange() {
        let dns = SystemDns::with_server(fake_dns().await);
        assert_eq!(
            dns.aaaa("example.org").await.unwrap(),
            vec!["2a03:3b40:fe:1cb::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(
            dns.a("example.org").await.unwrap(),
            vec![Ipv4Addr::new(192, 0, 2, 10)]
        );
        let mut ns = dns.ns("example.org").await.unwrap();
        ns.sort();
        assert_eq!(ns, vec!["ns1.example.net", "ns2.example.net"]);
        let mx = dns.mx("example.org").await.unwrap();
        assert_eq!(
            (mx[0].preference, mx[0].host.as_str()),
            (10, "mail.example.org")
        );
        // A TXT record split into several strings is joined back together.
        assert_eq!(
            dns.txt("example.org").await.unwrap(),
            vec!["24971 | 2a03:3b40::/32 | CZ | ripencc |"]
        );
        assert_eq!(
            dns.ptr("1.2.0.192.in-addr.arpa").await.unwrap(),
            vec!["host.example.net"]
        );
    }

    #[tokio::test]
    async fn missing_names_are_empty_answers_not_errors() {
        let dns = SystemDns::with_server(fake_dns().await);
        assert!(dns.aaaa("nope.example").await.unwrap().is_empty());
        assert!(dns.mx("nope.example").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn silent_resolver_is_an_error() {
        // Bound but never answered: every query times out.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns = SystemDns::with_server(socket.local_addr().unwrap());
        assert!(dns.aaaa("example.org").await.is_err());
    }

    #[tokio::test]
    async fn end_to_end_check_against_the_fake_server() {
        let dns = SystemDns::with_server(fake_dns().await);
        let prober = TcpProber {
            timeout: Duration::from_millis(200),
            has_ipv6: false,
        };
        let report = crate::check::check(&dns, &prober, "example.org", 1)
            .await
            .unwrap();
        assert_eq!(report.dns.zone.as_deref(), Some("example.org"));
        assert_eq!(report.web.aaaa.len(), 1);
        assert_eq!(report.mail.mx[0].host, "mail.example.org");
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["web"]["probes"][0]["status"], "unreachable");
        // AAAA for the site, but neither name servers nor mail have one: 25 of 75.
        assert_eq!(
            (json["score"].as_u64(), json["grade"].as_str()),
            (Some(33), Some("D"))
        );
    }
}
