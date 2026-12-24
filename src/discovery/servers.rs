//! The servers found so far, with what each protocol says joined together.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use super::name::{Membership, ServerName};
use super::wsd::EndpointAddress;

/// The port of a server that names none.
pub const SMB_PORT: u16 = 445;
/// The most addresses kept for one server.
pub const MAX_ADDRESSES: usize = 8;
/// The most servers one run holds. [`Notes`](super::Notes) counts the rest.
pub const MAX_SERVERS: usize = 1024;

/// Which server of a run a [`Found`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId(u32);

/// Which protocols found a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    Mdns,
    WsDiscovery,
    Both,
}

impl Via {
    fn and(self, other: Self) -> Self {
        if self == other { self } else { Self::Both }
    }
}

/// A server, with all that is known of it so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The same in every `Found` about this server: the newest replaces the
    /// ones before.
    pub id: ServerId,
    /// Servers reported before that turned out to be this one. They are not
    /// reported again.
    pub absorbed: Vec<ServerId>,
    /// One to eight addresses, in the order they were learned.
    pub addresses: Vec<IpAddr>,
    /// The interface that the IPv6 link-local addresses are on, as the scope
    /// id of the answers. 0 when no answer gave one.
    pub scope_id: u32,
    /// [`SMB_PORT`] unless the server names another.
    pub port: u16,
    /// `None` until the server gives a usable name. That may be never.
    pub name: Option<ServerName>,
    pub workgroup: Option<Membership>,
    pub via: Via,
}

/// An address, with the interface it is on where that matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Address {
    ip: IpAddr,
    /// 0 for anything but a link-local IPv6 address, and where it is not known.
    scope_id: u32,
}

impl Address {
    pub(super) fn new(ip: IpAddr, scope_id: u32) -> Self {
        let scoped = match ip {
            IpAddr::V4(_) => false,
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
        Self {
            ip,
            scope_id: if scoped { scope_id } else { 0 },
        }
    }

    /// The same link-local address on two interfaces is two machines.
    fn is_same(self, other: Self) -> bool {
        self.ip == other.ip
            && (self.scope_id == other.scope_id || self.scope_id == 0 || other.scope_id == 0)
    }
}

/// How good a name is. A better one takes the place of a worse one; between
/// equals the first stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum NameRank {
    /// A description of the device.
    Friendly,
    /// What the server is called on the network.
    Own,
}

/// What one answer says about one server.
pub(super) struct Claim {
    pub(super) addresses: Vec<Address>,
    /// `None` when the protocol does not say.
    pub(super) port: Option<u16>,
    pub(super) name: Option<(NameRank, ServerName)>,
    pub(super) workgroup: Option<Membership>,
    pub(super) endpoint: Option<EndpointAddress>,
    pub(super) via: Via,
}

struct Server {
    addresses: Vec<Address>,
    port: Option<u16>,
    name: Option<(NameRank, ServerName)>,
    workgroup: Option<Membership>,
    endpoint: Option<EndpointAddress>,
    via: Via,
    absorbed: Vec<ServerId>,
    /// Whether the caller has seen it.
    reported: bool,
}

impl Server {
    /// Takes in what is new and says whether anything was.
    fn learn(&mut self, claim: Claim) -> bool {
        let mut learned = false;
        for address in claim.addresses {
            let has_room = self.addresses.len() < MAX_ADDRESSES;
            match self.addresses.iter_mut().find(|own| own.is_same(address)) {
                Some(own) if own.scope_id == 0 && address.scope_id != 0 => {
                    own.scope_id = address.scope_id;
                    learned = true;
                }
                Some(_) => {}
                None if has_room => {
                    self.addresses.push(address);
                    learned = true;
                }
                None => {}
            }
        }
        if self.port.is_none() && claim.port.is_some() {
            learned |= claim.port != Some(SMB_PORT);
            self.port = claim.port;
        }
        if let Some((rank, name)) = claim.name
            && self.name.as_ref().is_none_or(|(own, _)| *own < rank)
        {
            self.name = Some((rank, name));
            learned = true;
        }
        if self.workgroup.is_none() && claim.workgroup.is_some() {
            self.workgroup = claim.workgroup;
            learned = true;
        }
        if self.endpoint.is_none() {
            self.endpoint = claim.endpoint;
        }
        let via = self.via.and(claim.via);
        learned |= via != self.via;
        self.via = via;
        learned
    }
}

#[derive(Default)]
pub(super) struct Servers {
    known: BTreeMap<ServerId, Server>,
    last_id: u32,
    /// Servers with something the caller has not seen, each once.
    changed: VecDeque<ServerId>,
}

/// There was no room for a new server.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Full;

impl Servers {
    /// Joins an answer to the servers that share an address or an endpoint
    /// with it, or makes a new one. Servers that turn out to be one become the
    /// oldest of them.
    ///
    /// Two services on one address with different ports stay two servers.
    pub(super) fn claim(&mut self, claim: Claim) -> Result<(), Full> {
        if claim.addresses.is_empty() {
            return Ok(());
        }
        let mut same: Vec<(ServerId, Option<u16>)> = self
            .known
            .iter()
            .filter(|(_, server)| {
                let shares_address = claim
                    .addresses
                    .iter()
                    .any(|address| server.addresses.iter().any(|own| own.is_same(*address)));
                shares_address || (claim.endpoint.is_some() && server.endpoint == claim.endpoint)
            })
            .map(|(id, server)| (*id, server.port))
            .collect();
        // An answer without a port is about the usual port when there is a
        // choice.
        let port = claim.port.or_else(|| {
            let mut ports = same.iter().filter_map(|(_, port)| *port);
            let first = ports.next();
            if ports.any(|port| port == SMB_PORT) {
                Some(SMB_PORT)
            } else {
                first
            }
        });
        same.retain(|(_, own)| own.is_none() || port.is_none() || *own == port);

        let Some((&(id, _), others)) = same.split_first() else {
            return self.add(claim);
        };
        let mut learned = false;
        for (other, _) in others {
            if let Some(other) = self.remove(*other)
                && let Some(server) = self.known.get_mut(&id)
            {
                server.absorbed.extend(other.absorbed);
                server.learn(other.claim);
                learned = true;
            }
        }
        if let Some(server) = self.known.get_mut(&id) {
            learned |= server.learn(claim);
        }
        if learned {
            self.mark_changed(id);
        }
        Ok(())
    }

    fn add(&mut self, claim: Claim) -> Result<(), Full> {
        if self.known.len() >= MAX_SERVERS {
            return Err(Full);
        }
        self.last_id = self.last_id.wrapping_add(1);
        let id = ServerId(self.last_id);
        let mut addresses: Vec<Address> = Vec::new();
        for address in claim.addresses {
            if addresses.len() < MAX_ADDRESSES && !addresses.iter().any(|a| a.is_same(address)) {
                addresses.push(address);
            }
        }
        self.known.insert(
            id,
            Server {
                addresses,
                port: claim.port,
                name: claim.name,
                workgroup: claim.workgroup,
                endpoint: claim.endpoint,
                via: claim.via,
                absorbed: Vec::new(),
                reported: false,
            },
        );
        self.mark_changed(id);
        Ok(())
    }

    /// Takes a server out, as something for another one to learn.
    fn remove(&mut self, id: ServerId) -> Option<Absorbed> {
        let server = self.known.remove(&id)?;
        self.changed.retain(|changed| *changed != id);
        let mut absorbed = server.absorbed;
        if server.reported {
            absorbed.push(id);
        }
        Some(Absorbed {
            absorbed,
            claim: Claim {
                addresses: server.addresses,
                port: server.port,
                name: server.name,
                workgroup: server.workgroup,
                endpoint: server.endpoint,
                via: server.via,
            },
        })
    }

    fn mark_changed(&mut self, id: ServerId) {
        if !self.changed.contains(&id) {
            self.changed.push_back(id);
        }
    }

    /// The next server the caller has not seen as it is now.
    pub(super) fn next_changed(&mut self) -> Option<Found> {
        let id = self.changed.pop_front()?;
        let server = self.known.get_mut(&id)?;
        server.reported = true;
        Some(Found {
            id,
            absorbed: std::mem::take(&mut server.absorbed),
            addresses: server.addresses.iter().map(|address| address.ip).collect(),
            scope_id: server
                .addresses
                .iter()
                .map(|address| address.scope_id)
                .find(|scope_id| *scope_id != 0)
                .unwrap_or(0),
            port: server.port.unwrap_or(SMB_PORT),
            name: server.name.as_ref().map(|(_, name)| name.clone()),
            workgroup: server.workgroup.clone(),
            via: server.via,
        })
    }
}

struct Absorbed {
    absorbed: Vec<ServerId>,
    claim: Claim,
}

/// Whether another machine could be reached at this address at all.
pub(super) fn is_dialable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            // All of 0.0.0.0/8 means "this network" and never a host.
            !(ip.octets()[0] == 0 || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast())
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.to_ipv4_mapped().is_some())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(addresses: &[&str], port: Option<u16>, via: Via) -> Claim {
        Claim {
            addresses: addresses
                .iter()
                .map(|address| Address::new(address.parse().unwrap(), 0))
                .collect(),
            port,
            name: None,
            workgroup: None,
            endpoint: None,
            via,
        }
    }

    fn named(rank: NameRank, name: &str) -> Claim {
        Claim {
            name: Some((rank, ServerName::new(name).unwrap())),
            ..claim(&["10.0.0.1"], None, Via::WsDiscovery)
        }
    }

    fn all(servers: &mut Servers) -> Vec<Found> {
        std::iter::from_fn(|| servers.next_changed()).collect()
    }

    #[test]
    fn a_claim_with_nothing_new_is_not_reported() {
        let mut servers = Servers::default();
        for _ in 0..2 {
            servers
                .claim(claim(&["10.0.0.1"], Some(445), Via::Mdns))
                .unwrap();
        }
        assert_eq!(all(&mut servers).len(), 1);
        servers
            .claim(claim(&["10.0.0.1"], Some(445), Via::Mdns))
            .unwrap();
        assert_eq!(all(&mut servers), []);
    }

    #[test]
    fn an_answer_that_ties_two_servers_together_joins_them() {
        let mut servers = Servers::default();
        for address in ["10.0.0.1", "10.0.0.2"] {
            servers
                .claim(claim(&[address], None, Via::WsDiscovery))
                .unwrap();
        }
        let before = all(&mut servers);
        assert_eq!(before.len(), 2);
        servers
            .claim(claim(&["10.0.0.2", "10.0.0.1"], Some(445), Via::Mdns))
            .unwrap();
        let after = all(&mut servers);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, before[0].id);
        assert_eq!(after[0].absorbed, [before[1].id]);
        assert_eq!(after[0].addresses.len(), 2);
        assert_eq!(after[0].via, Via::Both);
    }

    #[test]
    fn a_server_nobody_saw_is_absorbed_without_a_word() {
        let mut servers = Servers::default();
        for addresses in [&["10.0.0.1"][..], &["10.0.0.2"], &["10.0.0.1", "10.0.0.2"]] {
            servers
                .claim(claim(addresses, Some(445), Via::Mdns))
                .unwrap();
        }
        let found = all(&mut servers);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].absorbed, []);
    }

    #[test]
    fn two_ports_on_one_address_are_two_servers() {
        let mut servers = Servers::default();
        for port in [1445, 445] {
            servers
                .claim(claim(&["10.0.0.1"], Some(port), Via::Mdns))
                .unwrap();
        }
        // No port given: it is about the one on the usual port.
        servers
            .claim(claim(&["10.0.0.1"], None, Via::WsDiscovery))
            .unwrap();
        let found = all(&mut servers);
        assert_eq!(
            found.iter().map(|f| (f.port, f.via)).collect::<Vec<_>>(),
            [(1445, Via::Mdns), (445, Via::Both)]
        );
    }

    #[test]
    fn a_port_learned_later_replaces_the_assumed_one() {
        let mut servers = Servers::default();
        servers
            .claim(claim(&["10.0.0.1"], None, Via::WsDiscovery))
            .unwrap();
        assert_eq!(all(&mut servers)[0].port, SMB_PORT);
        servers
            .claim(claim(&["10.0.0.1"], Some(1445), Via::Mdns))
            .unwrap();
        assert_eq!(all(&mut servers)[0].port, 1445);
    }

    #[test]
    fn a_better_name_wins_and_an_equal_one_does_not() {
        let mut servers = Servers::default();
        for (rank, name, shown) in [
            (NameRank::Friendly, "WSD Device nas", "WSD Device nas"),
            (NameRank::Own, "NAS", "NAS"),
            (NameRank::Own, "Other", "NAS"),
            (NameRank::Friendly, "Third", "NAS"),
        ] {
            servers.claim(named(rank, name)).unwrap();
            servers.changed.push_back(ServerId(1));
            let found = servers.next_changed().unwrap();
            assert_eq!(found.name.unwrap().as_str(), shown);
            servers.changed.clear();
        }
    }

    #[test]
    fn link_local_addresses_are_told_apart_by_interface() {
        let on = |scope_id| Claim {
            addresses: vec![Address::new("fe80::1".parse().unwrap(), scope_id)],
            ..claim(&[], Some(445), Via::Mdns)
        };
        let mut servers = Servers::default();
        servers.claim(on(2)).unwrap();
        servers.claim(on(3)).unwrap();
        let scopes: Vec<_> = all(&mut servers).iter().map(|f| f.scope_id).collect();
        assert_eq!(scopes, [2, 3]);
        // The scope means nothing for any other address.
        assert_eq!(
            Address::new("fd00::1".parse().unwrap(), 2),
            Address::new("fd00::1".parse().unwrap(), 3)
        );
    }

    #[test]
    fn addresses_are_capped() {
        let mut servers = Servers::default();
        for last in 1..=20 {
            let next = format!("10.0.0.{last}");
            servers
                .claim(claim(&["10.0.0.1", &next], Some(445), Via::Mdns))
                .unwrap();
        }
        assert_eq!(all(&mut servers)[0].addresses.len(), MAX_ADDRESSES);
    }
}
