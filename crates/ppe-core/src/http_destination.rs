// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Private destinations a host permits its transport to reach.
//
// `http_addr` says which addresses a transport must refuse. This is the
// exception list a host may hold against it. It is a Rust value a host builds,
// never a policy document, because a document that could extend it could reach
// anything the gateway can.
//
// An entry is a host, its ports and its networks. The networks are what stop DNS
// from escaping it: a permitted name that starts resolving somewhere else is
// refused on the address being dialled. A host has one entry, so a resolver that
// does not see the port can still decide.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::http_addr::private_address_reason;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The ranges a permitted network must sit inside, so that a wide network
/// cannot sweep in a range nobody named.
const PERMITTED_RANGES: [(IpAddr, u8); 9] = [
    (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
];

/// Cloud credential endpoints. A network reaches one only by naming exactly it.
const METADATA_ADDRESSES: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
];

// -----------------------------------------------------------------------------
// Public types
// -----------------------------------------------------------------------------

/// Why a [`PrivateDestinations`] list could not be built.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PrivateDestinationError {
    /// Two entries name one host.
    #[error("`{0}` is listed twice; give it one entry with all its ports and networks")]
    DuplicateHost(String),

    /// The host is empty or carries more than a host.
    #[error("`{0}` is not a host name or IP address")]
    InvalidHost(String),

    /// The network is not `address/prefix`, or has bits set past the prefix.
    #[error("`{0}` is not a network such as `10.1.0.0/16`")]
    InvalidNetwork(String),

    /// The network is not inside one loopback, private, shared or link-local
    /// range.
    #[error("`{0}` is not inside one private range")]
    NotPrivate(String),
}

/// One private host, and where it may be reached.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateDestination {
    host: String,
    networks: Vec<Network>,
    ports: Vec<u16>,
}

impl PrivateDestination {
    /// Permit `host` on `ports` while it resolves inside `networks`.
    ///
    /// `host` is a name or IP address as it appears in a URL. A network is an
    /// address or `address/prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`PrivateDestinationError`] when the host or a network is
    /// malformed, or a network is wider than one private range.
    pub fn new(
        host: &str,
        ports: &[u16],
        networks: &[&str],
    ) -> Result<Self, PrivateDestinationError> {
        let normalized = normalize_host(host);
        let is_name = !normalized.is_empty()
            && normalized
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
        if !is_name && normalized.parse::<IpAddr>().is_err() {
            return Err(PrivateDestinationError::InvalidHost(host.to_owned()));
        }
        Ok(Self {
            host: normalized,
            networks: networks
                .iter()
                .map(|network| Network::parse_private(network))
                .collect::<Result<_, _>>()?,
            ports: ports.to_vec(),
        })
    }
}

/// The private destinations a host permits, for a transport to consult.
///
/// Empty by default, which refuses every private address.
///
/// ```
/// use praxis_policy_core::http_destination::{PrivateDestination, PrivateDestinations};
///
/// let permitted = PrivateDestinations::new([PrivateDestination::new(
///     "idp.internal",
///     &[8443],
///     &["10.1.0.0/16"],
/// )?])?;
/// let inside = "10.1.2.3".parse().unwrap();
/// let metadata = "169.254.169.254".parse().unwrap();
/// assert_eq!(permitted.denial("idp.internal", &inside), None);
/// assert!(permitted.denial("idp.internal", &metadata).is_some());
/// assert!(permitted.denial("other.internal", &inside).is_some());
/// assert!(permitted.port_denial("idp.internal", 9000).is_some());
/// # Ok::<(), praxis_policy_core::http_destination::PrivateDestinationError>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PrivateDestinations(Vec<PrivateDestination>);

impl PrivateDestinations {
    /// A list permitting exactly `destinations`.
    ///
    /// # Errors
    ///
    /// Returns [`PrivateDestinationError::DuplicateHost`] when two entries name
    /// one host.
    pub fn new(
        destinations: impl IntoIterator<Item = PrivateDestination>,
    ) -> Result<Self, PrivateDestinationError> {
        let mut permitted: Vec<PrivateDestination> = Vec::new();
        for destination in destinations {
            if permitted.iter().any(|entry| entry.host == destination.host) {
                return Err(PrivateDestinationError::DuplicateHost(destination.host));
            }
            permitted.push(destination);
        }
        Ok(Self(permitted))
    }

    /// Why a request to `host` must not dial `address`, or `None` when it may.
    ///
    /// Call it with the address about to be connected to, not one resolved
    /// earlier. Pair it with [`Self::port_denial`], which the address cannot
    /// answer.
    #[must_use]
    pub fn denial(&self, host: &str, address: &IpAddr) -> Option<&'static str> {
        let reason = private_address_reason(address)?;
        let permitted = self.entry(host).is_some_and(|entry| {
            entry
                .networks
                .iter()
                .any(|network| network.reaches(address))
        });
        (!permitted).then_some(reason)
    }

    /// Why a request must not use `port` on `host`, or `None` when it may.
    ///
    /// A listed host is reachable only on its listed ports.
    #[must_use]
    pub fn port_denial(&self, host: &str, port: u16) -> Option<&'static str> {
        let entry = self.entry(host)?;
        (!entry.ports.contains(&port))
            .then_some("a permitted private host is reachable only on its listed ports")
    }

    fn entry(&self, host: &str) -> Option<&PrivateDestination> {
        let host = normalize_host(host);
        self.0.iter().find(|entry| entry.host == host)
    }
}

// -----------------------------------------------------------------------------
// Private types
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    fn parse_private(network: &str) -> Result<Self, PrivateDestinationError> {
        let parsed = Self::parse(network)
            .ok_or_else(|| PrivateDestinationError::InvalidNetwork(network.to_owned()))?;
        let is_private = PERMITTED_RANGES.iter().any(|(address, prefix)| {
            let range = Self {
                address: *address,
                prefix: *prefix,
            };
            parsed.prefix >= range.prefix && range.contains(&parsed.address)
        });
        if !is_private {
            return Err(PrivateDestinationError::NotPrivate(network.to_owned()));
        }
        Ok(parsed)
    }

    fn parse(network: &str) -> Option<Self> {
        let (address, prefix) = network
            .split_once('/')
            .map_or((network, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address.parse().ok()?;
        let prefix = match prefix {
            Some(prefix) => prefix.parse().ok()?,
            None => width(&address),
        };
        let host_bits = u32::from(width(&address).checked_sub(prefix)?);
        let shifted = bits(&address).checked_shr(host_bits).unwrap_or(0);
        (shifted.checked_shl(host_bits).unwrap_or(0) == bits(&address))
            .then_some(Self { address, prefix })
    }

    fn contains(&self, address: &IpAddr) -> bool {
        let host_bits = u32::from(width(&self.address).saturating_sub(self.prefix));
        self.address.is_ipv4() == address.is_ipv4()
            && bits(&self.address).checked_shr(host_bits) == bits(address).checked_shr(host_bits)
    }

    fn reaches(&self, address: &IpAddr) -> bool {
        let address = canonical(*address);
        let names_exactly = self.prefix == width(&self.address);
        (names_exactly || !METADATA_ADDRESSES.contains(&address)) && self.contains(&address)
    }
}

// -----------------------------------------------------------------------------
// Private utilities
// -----------------------------------------------------------------------------

fn normalize_host(host: &str) -> String {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// An IPv4-mapped IPv6 address reaches the IPv4 host it carries.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

const fn width(address: &IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn bits(address: &IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(u32::from(*v4)),
        IpAddr::V6(v6) => u128::from(*v6),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn a_permitted_host_reaches_only_its_networks() {
        let list = list("idp.internal", &["10.1.0.0/16", "fd12:3456::/32"]);
        for address in [
            "10.1.0.1",
            "10.1.255.255",
            "::ffff:10.1.0.1",
            "fd12:3456::9",
        ] {
            assert_eq!(denial(&list, "idp.internal", address), None, "{address}");
        }
        for address in [
            "10.2.0.1",
            "127.0.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "::1",
            "fd12:3457::9",
            "64:ff9b::a01:1",
            "0.0.0.0",
        ] {
            assert!(
                denial(&list, "idp.internal", address).is_some(),
                "{address} is outside the listed networks"
            );
        }
    }

    #[test]
    fn another_host_gains_nothing() {
        let list = list("localhost", &["127.0.0.0/8"]);
        for host in ["localhost.evil.example", "evil.example", "127.0.0.1", ""] {
            assert!(
                denial(&list, host, "127.0.0.1").is_some(),
                "{host} is not listed"
            );
        }
        for host in ["localhost", "LOCALHOST", "localhost."] {
            assert_eq!(denial(&list, host, "127.0.0.1"), None, "{host}");
        }
        assert_eq!(
            denial(&list, "evil.example", "8.8.8.8"),
            None,
            "a public address needs no entry"
        );
    }

    #[test]
    fn metadata_is_reached_only_by_naming_its_exact_address() {
        for (wide, exact) in [
            ("169.254.0.0/16", "169.254.169.254"),
            ("169.254.169.254/31", "169.254.169.254"),
            ("169.254.0.0/16", "169.254.170.2"),
            ("100.64.0.0/10", "100.100.100.200"),
            ("fc00::/7", "fd00:ec2::254"),
        ] {
            assert!(
                denial(&list("m", &[wide]), "m", exact).is_some(),
                "{wide} must not sweep in {exact}"
            );
            assert_eq!(denial(&list("m", &[exact]), "m", exact), None, "{exact}");
        }
        assert!(
            denial(
                &list("m", &["169.254.0.0/16"]),
                "m",
                "::ffff:169.254.169.254"
            )
            .is_some(),
            "a mapped address is the address it carries"
        );
    }

    #[test]
    fn a_listed_host_keeps_to_its_ports() {
        let list = list("idp.internal", &["10.0.0.0/8"]);
        assert_eq!(list.port_denial("IDP.internal", 8443), None);
        assert!(list.port_denial("idp.internal", 6379).is_some());
        assert_eq!(
            list.port_denial("other.example", 6379),
            None,
            "an unlisted host has no port rule"
        );
    }

    #[test]
    fn malformed_and_wide_entries_are_refused() {
        for host in ["", "a b", "a/b", "user@host", "host:80", "[::1"] {
            assert_eq!(
                PrivateDestination::new(host, &[80], &["10.0.0.0/8"]),
                Err(PrivateDestinationError::InvalidHost(host.to_owned()))
            );
        }
        for network in [
            "",
            "10.0.0.0/33",
            "10.0.0.1/8",
            "10.0.0.0/",
            "x/8",
            "::/129",
        ] {
            assert_eq!(
                PrivateDestination::new("h", &[80], &[network]),
                Err(PrivateDestinationError::InvalidNetwork(network.to_owned()))
            );
        }
        for network in [
            "0.0.0.0/0",
            "::/0",
            "8.8.8.8",
            "10.0.0.0/7",
            "fc00::/6",
            "::",
        ] {
            assert_eq!(
                PrivateDestination::new("h", &[80], &[network]),
                Err(PrivateDestinationError::NotPrivate(network.to_owned()))
            );
        }
        let entry = |host| PrivateDestination::new(host, &[80], &["10.0.0.0/8"]).expect("entry");
        assert_eq!(
            PrivateDestinations::new([entry("a"), entry("A.")]),
            Err(PrivateDestinationError::DuplicateHost("a".to_owned()))
        );
    }

    #[test]
    fn an_ipv6_literal_host_is_named_with_or_without_brackets() {
        let list = list("[::1]", &["::1"]);
        assert_eq!(denial(&list, "::1", "::1"), None);
        assert_eq!(denial(&list, "[::1]", "::1"), None);
    }

    #[test]
    fn the_default_list_permits_no_private_address() {
        let list = PrivateDestinations::default();
        for address in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"] {
            assert!(denial(&list, "localhost", address).is_some(), "{address}");
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn list(host: &str, networks: &[&str]) -> PrivateDestinations {
        let entry = PrivateDestination::new(host, &[8443], networks).expect("entry");
        PrivateDestinations::new([entry]).expect("list")
    }

    fn denial(list: &PrivateDestinations, host: &str, address: &str) -> Option<&'static str> {
        list.denial(host, &address.parse().expect("address"))
    }
}
