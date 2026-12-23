//! Address resolution and preference ordering, upstream `src/common/io/socket/address.c`.
//!
//! [`addr_info_new`] resolves a host and port into an ordered address list. [`addr_info_sort`]
//! reorders that list using upstream's rules — alternate IPv6 and IPv4 starting with IPv6, but
//! let a previously preferred address for the same host win and set the family to alternate from
//! there. [`addr_info_prefer`] records that preference process-wide, keyed by host, exactly as
//! upstream's `addressInfoLocal.prefList` does.
//!
//! # Renderers
//!
//! [`addr_info_to_str`] renders one address in the same numeric form upstream gets from
//! `getnameinfo(..., NI_NUMERICHOST)` — a bare dotted IPv4, a bare colon IPv6 (no brackets).
//! [`addr_info_to_name`] renders `<host>:<port>` and appends ` (<address>)` only when the address
//! text differs from the host, which is what feeds `unable to connect to '...'` and the session
//! name. [`addr_info_to_log`] renders the full debug form
//! `{host: {"<host>"}, port: <port>, list: [<name>, ...]}`.
//!
//! # Unix domain sockets (PgBackRust extension)
//!
//! Upstream's address layer only speaks TCP/UDP. PgBackRust's local protocol pair runs over a
//! `UnixStream`, so a host that is an absolute path is accepted here as a Unix domain socket and
//! rendered as the path. Upstream would reject such a host from `getaddrinfo`, so this is
//! additive: no TCP/UDP lookup changes. A Unix address has no port, so `port == 0` is allowed for
//! the path form.

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Mutex;

use crate_error::Error;
use crate_error::error_type;
use crate_error::name;

/// The internet family used by the alternating sort, upstream `AF_INET`/`AF_INET6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressFamily {
    V4,
    V6,
}

impl AddressFamily {
    /// The opposite family, i.e. the alternation switch in `addrInfoSort()`.
    fn flip(self) -> Self {
        match self {
            AddressFamily::V4 => AddressFamily::V6,
            AddressFamily::V6 => AddressFamily::V4,
        }
    }
}

/// A resolved address.
///
/// Upstream carries a `struct addrinfo`; the port is not part of it (it is formatted into the
/// `ai_addr`). Rust's [`SocketAddr`] already includes the port, so the port is kept there too and
/// duplicated into [`AddressInfo`] for the renderers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// Internet socket address, upstream an `AF_INET`/`AF_INET6` `addrinfo`.
    Inet(SocketAddr),
    /// Unix domain socket path (PgBackRust extension, see the module docs).
    Unix(PathBuf),
}

impl Address {
    /// The family of an internet address, or `None` for a Unix domain socket.
    fn family(&self) -> Option<AddressFamily> {
        match self {
            Address::Inet(SocketAddr::V4(_)) => Some(AddressFamily::V4),
            Address::Inet(SocketAddr::V6(_)) => Some(AddressFamily::V6),
            Address::Unix(_) => None,
        }
    }

    /// Is this an IPv6 internet address? Used by the preference logic to pick the alternating
    /// family (`addrFirstItem->info->ai_family == AF_INET6`).
    fn is_v6(&self) -> bool {
        matches!(self, Address::Inet(SocketAddr::V6(_)))
    }
}

/// One address in an [`AddressInfo`] list, upstream `AddressInfoItem`.
#[derive(Clone, Debug)]
pub struct AddressInfoItem {
    /// The address rendered as a string, upstream `AddressInfoItem.name`.
    pub name: String,
    /// The resolved address, upstream `AddressInfoItem.info`.
    pub info: Address,
}

/// A host lookup result, upstream `AddressInfo`.
#[derive(Debug)]
pub struct AddressInfo {
    /// Host that was looked up, upstream `AddressInfoPub.host`.
    host: String,
    /// Port that was looked up, upstream `AddressInfoPub.port`.
    port: u32,
    /// Resolved addresses in resolver order, upstream `AddressInfoPub.list`.
    list: Vec<AddressInfoItem>,
}

impl AddressInfo {
    /// The lookup host, upstream `addrInfoHost()`.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The lookup port, upstream `addrInfoPort()`.
    #[must_use]
    pub fn port(&self) -> u32 {
        self.port
    }

    /// The number of resolved addresses, upstream `addrInfoSize()`.
    #[must_use]
    pub fn size(&self) -> usize {
        self.list.len()
    }

    /// The address at `index`, upstream `addrInfoGet()`.
    #[must_use]
    pub fn get(&self, index: usize) -> &AddressInfoItem {
        &self.list[index]
    }
}

/// One host preference, upstream `AddressInfoPreference`.
struct AddressPreference {
    host: String,
    address: String,
}

/// Preferences recorded by [`addr_info_prefer`], upstream `addressInfoLocal.prefList`.
///
/// The C list is sorted ascending by host and looked up with a binary search; a linear scan over
/// a `Vec` returns the same entry and is what the port uses.
static PREF_LIST: Mutex<Vec<AddressPreference>> = Mutex::new(Vec::new());

/// Render an internet address numerically, upstream `getnameinfo(..., NI_NUMERICHOST)`.
///
/// IPv6 is rendered without brackets (`::1`), matching `getnameinfo`. A non-zero scope id is
/// appended as `%<scope>` as the libc call does for a scoped address.
fn render_inet(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => v4.ip().to_string(),
        SocketAddr::V6(v6) => {
            if v6.scope_id() == 0 {
                v6.ip().to_string()
            } else {
                format!("{}%{}", v6.ip(), v6.scope_id())
            }
        }
    }
}

/// Convert an address to its numeric string form, upstream `addrInfoToStr()`.
///
/// For an internet address this is the `NI_NUMERICHOST` form; for a Unix domain socket it is the
/// path (PgBackRust extension).
#[must_use]
pub fn addr_info_to_str(address: &Address) -> String {
    match address {
        Address::Inet(addr) => render_inet(addr),
        Address::Unix(path) => path.display().to_string(),
    }
}

/// Generate the host/port/address name, upstream `addrInfoToName()`.
///
/// The address is appended only when it differs from the host, so a literal address stays
/// `<host>:<port>`. A Unix domain socket has no port and renders as its path (PgBackRust
/// extension).
#[must_use]
pub fn addr_info_to_name(host: &str, port: u32, address: &Address) -> String {
    match address {
        Address::Unix(path) => path.display().to_string(),
        Address::Inet(_) => {
            let address_text = addr_info_to_str(address);

            if host == address_text {
                format!("{host}:{port}")
            } else {
                format!("{host}:{port} ({address_text})")
            }
        }
    }
}

/// Render the debug form of an address list, upstream `addrInfoToLog()`.
///
/// Format: `{host: {"<host>"}, port: <port>, list: [<name>, <name>]}`. `strToLog()` renders a
/// string as `{"<value>"}`, hence the quoted host.
#[must_use]
pub fn addr_info_to_log(this: &AddressInfo) -> String {
    let names = this
        .list
        .iter()
        .map(|item| item.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{{host: {{\"{}\"}}, port: {}, list: [{}]}}",
        this.host, this.port, names
    )
}

/// Resolve a host and port into an address list, upstream `addrInfoNew()`.
///
/// The list is in resolver order; call [`addr_info_sort`] before using it if alternating
/// preference is wanted. A host that is an absolute path is treated as a Unix domain socket
/// (PgBackRust extension, see the module docs).
///
/// # Errors
/// `host-connect` when the host cannot be resolved, with upstream's
/// `unable to get address for '<host>'` message plus the system error.
pub fn addr_info_new(host: &str, port: u32) -> crate::Result<AddressInfo> {
    assert!(!host.is_empty(), "host must not be empty");

    let list = if host.starts_with('/') {
        vec![AddressInfoItem {
            name: host.to_string(),
            info: Address::Unix(PathBuf::from(host)),
        }]
    } else {
        assert!(port != 0, "port must not be zero");
        assert!(port <= u32::from(u16::MAX), "port must fit in a u16");

        let resolved = (host, port as u16).to_socket_addrs().map_err(|error| {
            Error::throw_sys(
                error_type(name::HOST_CONNECT),
                error.raw_os_error().unwrap_or(0),
                format!("unable to get address for '{host}'"),
            )
        })?;

        let mut list = Vec::new();

        for addr in resolved {
            let info = Address::Inet(addr);
            let name = addr_info_to_str(&info);
            list.push(AddressInfoItem { name, info });
        }

        list
    };

    Ok(AddressInfo {
        host: host.to_string(),
        port,
        list,
    })
}

/// The address recorded as preferred for `host`, if any (`lstFind(addressInfoLocal.prefList)`).
fn preference_find(host: &str) -> Option<String> {
    PREF_LIST
        .lock()
        .expect("address preference list poisoned")
        .iter()
        .find(|pref| pref.host == host)
        .map(|pref| pref.address.clone())
}

/// Sort addresses alternating IPv6 and IPv4, upstream `addrInfoSort()`.
///
/// Starts with IPv6 unless a preferred address for the host is in the list, in which case the
/// preferred address is moved to the front and the alternation starts at the opposite family.
/// When the required family runs out the remaining addresses are left in place.
pub fn addr_info_sort(this: &mut AddressInfo) {
    let size = this.list.len();

    // Only sort if there is more than one address
    if size <= 1 {
        return;
    }

    // By default start with IPv6 and first address
    let mut family = AddressFamily::V6;
    let mut addr_idx = 0usize;

    // If a preferred address is in the list then move it to the first position and update family
    if let Some(preferred) = preference_find(&this.host) {
        if let Some(find_idx) = this.list.iter().position(|item| item.name == preferred) {
            // Swap with first address if the address is not already first
            if find_idx != 0 {
                this.list.swap(0, find_idx);
            }

            // Set family and skip first address
            family = if this.list[0].info.is_v6() {
                AddressFamily::V4
            } else {
                AddressFamily::V6
            };
            addr_idx = 1;
        }
    }

    // Alternate IPv6 and IPv4 addresses
    while addr_idx < this.list.len() {
        let item_family = this.list[addr_idx].info.family();

        // If not the family we expect, search for one
        if item_family != Some(family) {
            let mut find_idx = addr_idx + 1;
            let mut found = false;

            while find_idx < this.list.len() {
                if this.list[find_idx].info.family() == Some(family) {
                    // Swap addresses
                    this.list.swap(addr_idx, find_idx);
                    found = true;
                    break;
                }

                find_idx += 1;
            }

            // Address of the required family not found so sorting is done
            if !found {
                break;
            }
        }

        // Switch family
        family = family.flip();
        addr_idx += 1;
    }
}

/// Record `index` as the preferred address for the host, upstream `addrInfoPrefer()`.
///
/// Later lookups for the same host put this address first in [`addr_info_sort`].
pub fn addr_info_prefer(this: &AddressInfo, index: usize) {
    let address = this.list[index].name.clone();
    let mut list = PREF_LIST.lock().expect("address preference list poisoned");

    if let Some(pref) = list.iter_mut().find(|pref| pref.host == this.host) {
        pref.address = address;
    } else {
        list.push(AddressPreference {
            host: this.host.clone(),
            address,
        });
        list.sort_by(|left, right| left.host.cmp(&right.host));
    }
}

/// Clear the process-wide preference list. Rust-native test helper: the C test relies on test
/// scheduling, this keeps the unit tests deterministic.
#[cfg(test)]
pub(crate) fn addr_info_prefer_clear() {
    PREF_LIST
        .lock()
        .expect("address preference list poisoned")
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    /// Serialises the tests that share the process-wide preference list.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Build an address list from numeric address strings, preserving input order.
    fn address_info(host: &str, addresses: &[&str]) -> AddressInfo {
        let list = addresses
            .iter()
            .map(|text| {
                let info = Address::Inet(text.parse::<SocketAddr>().unwrap());
                let name = addr_info_to_str(&info);
                AddressInfoItem { name, info }
            })
            .collect();

        AddressInfo {
            host: host.to_string(),
            port: 443,
            list,
        }
    }

    fn names(info: &AddressInfo) -> Vec<&str> {
        info.list.iter().map(|item| item.name.as_str()).collect()
    }

    #[test]
    fn renderers_are_byte_exact() {
        let v4 = Address::Inet("127.0.0.1:443".parse().unwrap());
        assert_eq!(addr_info_to_str(&v4), "127.0.0.1");
        assert_eq!(addr_info_to_name("127.0.0.1", 443, &v4), "127.0.0.1:443");
        assert_eq!(
            addr_info_to_name("localhost", 443, &v4),
            "localhost:443 (127.0.0.1)"
        );

        let v6 = Address::Inet("[::1]:443".parse().unwrap());
        assert_eq!(addr_info_to_str(&v6), "::1");
        assert_eq!(addr_info_to_name("::1", 443, &v6), "::1:443");
        assert_eq!(
            addr_info_to_name("localhost", 443, &v6),
            "localhost:443 (::1)"
        );

        let unix = Address::Unix(PathBuf::from("/tmp/pgbackrust.sock"));
        assert_eq!(addr_info_to_str(&unix), "/tmp/pgbackrust.sock");
        assert_eq!(
            addr_info_to_name("/tmp/pgbackrust.sock", 0, &unix),
            "/tmp/pgbackrust.sock"
        );
    }

    #[test]
    fn resolve_literal_and_dual_stack_hosts() {
        let _guard = TEST_LOCK.lock().unwrap();
        addr_info_prefer_clear();

        let v4 = addr_info_new("127.0.0.1", 443).unwrap();
        assert_eq!(v4.host(), "127.0.0.1");
        assert_eq!(v4.port(), 443);
        assert_eq!(v4.size(), 1);
        assert_eq!(v4.get(0).name, "127.0.0.1");
        assert_eq!(
            addr_info_to_log(&v4),
            "{host: {\"127.0.0.1\"}, port: 443, list: [127.0.0.1]}"
        );

        let v6 = addr_info_new("::1", 443).unwrap();
        assert_eq!(v6.size(), 1);
        assert_eq!(v6.get(0).name, "::1");

        // localhost resolves to both families on a dual-stack host. After the default sort the
        // first address must be IPv6, not whatever order the resolver returned.
        let mut localhost = addr_info_new("localhost", 443).unwrap();
        assert!(!localhost.list.is_empty());
        addr_info_sort(&mut localhost);
        assert!(is_v6(&localhost.get(0).info));

        let unix = addr_info_new("/tmp/pgbackrust-address.sock", 0).unwrap();
        assert_eq!(unix.size(), 1);
        assert_eq!(unix.get(0).name, "/tmp/pgbackrust-address.sock");
        assert_eq!(
            addr_info_to_str(&unix.get(0).info),
            "/tmp/pgbackrust-address.sock"
        );
    }

    #[test]
    fn sort_alternates_and_breaks_early() {
        let _guard = TEST_LOCK.lock().unwrap();
        addr_info_prefer_clear();

        let mut info = address_info(
            "sort-break-early",
            &[
                "127.0.0.1:0",
                "[::1]:0",
                "127.0.0.2:0",
                "[::2]:0",
                "[::3]:0",
                "[::4]:0",
            ],
        );
        addr_info_sort(&mut info);

        assert_eq!(
            names(&info),
            ["::1", "127.0.0.1", "::2", "127.0.0.2", "::3", "::4"]
        );
    }

    #[test]
    fn sort_uses_preference_order() {
        let _guard = TEST_LOCK.lock().unwrap();
        addr_info_prefer_clear();

        let host = "sort-preference-order";

        // A preference that is not in the list is ignored.
        let other = address_info(host, &["[::4]:0"]);
        addr_info_prefer(&other, 0);

        let mut info = address_info(host, &["127.0.0.1:0", "127.0.0.2:0", "[::1]:0", "[::2]:0"]);
        addr_info_sort(&mut info);
        assert_eq!(names(&info), ["::1", "127.0.0.2", "::2", "127.0.0.1"]);

        // Prefer IPv4 -> the list must start with the requested family, not IPv6.
        addr_info_prefer(&info, 1);
        addr_info_sort(&mut info);
        assert_eq!(names(&info), ["127.0.0.2", "::1", "127.0.0.1", "::2"]);

        // Prefer IPv6 -> reversed relative to the previous order.
        addr_info_prefer(&info, 3);
        addr_info_sort(&mut info);
        assert_eq!(names(&info), ["::2", "127.0.0.1", "::1", "127.0.0.2"]);
    }

    #[test]
    fn preference_survives_a_lookup() {
        let _guard = TEST_LOCK.lock().unwrap();
        addr_info_prefer_clear();

        // Record a preference for a real dual-stack name, then look it up again and confirm the
        // preferred address is dialled first.
        let first = addr_info_new("localhost", 443).unwrap();
        let Some(ipv4_idx) = first.list.iter().position(|item| item.name == "127.0.0.1") else {
            return;
        };

        addr_info_prefer(&first, ipv4_idx);

        let mut second = addr_info_new("localhost", 443).unwrap();
        addr_info_sort(&mut second);
        assert_eq!(second.get(0).name, "127.0.0.1");
    }

    fn is_v6(address: &Address) -> bool {
        address.is_v6()
    }
}
