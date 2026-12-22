//! One run of discovery: asks on every socket and joins up the answers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use aws_lc_rs::digest::{self, SHA256};

use super::mdns::{self, DnsName, MdnsQuestion, MdnsRecord, MdnsRefused, MdnsReply};
use super::name::ServerName;
use super::servers::{
    Address, Claim, Found, Full, MAX_ADDRESSES, MAX_SERVERS, NameRank, Servers, Via, is_dialable,
};
use super::socket::{
    DiscoverySocket, FetchRefused, MetadataFetch, MetadataRequest, SocketKind, SocketRefused,
};
use super::wsd::{
    self, EndpointAddress, MessageId, WsdKind, WsdMessage, WsdRefused, WsdTarget, WsdVersion,
};

/// The port every mDNS answer comes from.
const MDNS_PORT: u16 = 5353;
/// The most metadata requests running at once.
const MAX_FETCHES: usize = 16;
/// The most follow-up queries waiting on one socket.
const MAX_WAITING: usize = 64;
/// The probes on one socket whose answers are still taken.
const MAX_PROBES: usize = 4;
/// The most socket faults kept.
const MAX_FAULTS: usize = 32;

/// How to run a discovery.
#[derive(Clone)]
pub struct DiscoveryOptions {
    /// 16 bytes from the system's random source, new for each run. Every
    /// message id of the run is made from them; the crate draws none itself.
    pub seed: [u8; 16],
    /// How the first mDNS query asks to be answered. A resend always asks for
    /// multicast.
    pub mdns_reply: MdnsReply,
    /// Without it, WS-Discovery finds servers and their addresses but no
    /// names.
    pub metadata: Option<Arc<dyn MetadataFetch>>,
}

impl DiscoveryOptions {
    pub fn new(seed: [u8; 16]) -> Self {
        Self {
            seed,
            mdns_reply: MdnsReply::default(),
            metadata: None,
        }
    }
}

/// What a run left out or could not do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Notes {
    /// Answers about servers past the most that are held
    /// ([`MAX_SERVERS`]). One server may be counted several times.
    pub servers_dropped: u32,
    /// Datagrams that were too large or could not be read. Other machines'
    /// questions are not counted.
    pub datagrams_refused: u32,
    /// Metadata requests that failed or whose answer could not be read.
    pub metadata_refused: u32,
    /// What went wrong with the sockets: each different fault once, and at
    /// most 32.
    pub socket_faults: Vec<SocketFault>,
}

/// A refusal from one of the caller's sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketFault {
    pub kind: SocketKind,
    pub step: SocketStep,
    pub why: SocketRefused,
}

/// What a socket was doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketStep {
    /// The query was lost and the socket is still listened to.
    Send,
    /// The socket is no longer used.
    Receive,
}

/// A running discovery. Dropping it ends the run.
///
/// Every datagram it sends is a question to a multicast group. It answers
/// nobody, and asks at most one follow-up question of each protocol, and one
/// metadata request, per address that answered.
pub struct Discovery {
    lanes: Vec<Lane>,
    servers: Servers,
    services: Services,
    ids: MessageIds,
    /// Stands for this run in metadata requests.
    client: MessageId,
    resolves: BTreeSet<MessageId>,
    asked_mdns: BTreeSet<Address>,
    asked_wsd: BTreeSet<Address>,
    asked_metadata: BTreeSet<Address>,
    metadata: Option<Arc<dyn MetadataFetch>>,
    waiting: VecDeque<Fetch>,
    running: Vec<Pin<Box<dyn Future<Output = Fetched> + Send>>>,
    /// Which source is looked at first, so that a busy one holds up no other.
    turn: usize,
    notes: Notes,
}

impl Discovery {
    /// Prepares a run over these sockets, one entry per socket and any number
    /// of each kind. Nothing is sent before the first [`next`](Self::next).
    pub fn run(
        sockets: Vec<(SocketKind, Box<dyn DiscoverySocket>)>,
        options: DiscoveryOptions,
    ) -> Self {
        let mut ids = MessageIds {
            seed: options.seed,
            made: 0,
        };
        let client = ids.next();
        let lanes = sockets
            .into_iter()
            .map(|(kind, socket)| Lane::new(kind, socket))
            .collect();
        let mut discovery = Self {
            lanes,
            servers: Servers::default(),
            services: Services::default(),
            ids,
            client,
            resolves: BTreeSet::new(),
            asked_mdns: BTreeSet::new(),
            asked_wsd: BTreeSet::new(),
            asked_metadata: BTreeSet::new(),
            metadata: options.metadata,
            waiting: VecDeque::new(),
            running: Vec::new(),
            turn: 0,
            notes: Notes::default(),
        };
        discovery.ask(options.mdns_reply);
        discovery
    }

    /// Asks every question again, for answers that were lost. The questions
    /// go out during the next call of [`next`](Self::next).
    ///
    /// The caller decides when. Once or twice in a run is enough, the first
    /// time after at least one second and each later time after at least twice
    /// as long (RFC 6762 section 5.2). Servers already found answer again, and
    /// that is not reported.
    pub fn resend(&mut self) {
        self.ask(MdnsReply::Multicast);
    }

    fn ask(&mut self, reply: MdnsReply) {
        for lane in &mut self.lanes {
            let question = match lane.kind.protocol() {
                Protocol::Mdns => mdns::browse_query(reply),
                Protocol::WsDiscovery => {
                    // Each socket's probe has its own id. A server that hears
                    // two of them drops a second one with the same id.
                    let id = self.ids.next();
                    if lane.probes.len() >= MAX_PROBES {
                        lane.probes.pop_front();
                    }
                    lane.probes.push_back(id);
                    wsd::build_probe(id, WsdVersion::April2005)
                }
            };
            lane.question = Some(question);
        }
    }

    /// The next server found, or the next news of one found before: more
    /// addresses, a name, a second protocol. A server with nothing new is not
    /// returned again.
    ///
    /// This waits for as long as nothing is learned. `None` comes only when
    /// every socket has failed and no metadata request is left.
    ///
    /// cancel: safe. Nothing found is lost and no question is asked twice.
    pub async fn next(&mut self) -> Option<Found> {
        loop {
            if let Some(found) = self.servers.next_changed() {
                return Some(found);
            }
            self.start_fetches();
            match self.step().await {
                Step::Lane(at, LaneStep::Received(length, from)) => self.receive(at, length, from),
                Step::Lane(at, LaneStep::SendRefused(why)) => {
                    self.note_fault(at, SocketStep::Send, why);
                }
                Step::Lane(at, LaneStep::ReceiveRefused(why)) => {
                    self.note_fault(at, SocketStep::Receive, why);
                }
                Step::Fetched(fetched) => self.take_metadata(fetched),
                Step::Ended => return None,
            }
        }
    }

    /// What this run has left out or could not do so far.
    pub fn notes(&self) -> &Notes {
        &self.notes
    }

    /// Waits for one thing to happen. Whatever it returns has to be dealt with
    /// before the next await.
    async fn step(&mut self) -> Step {
        self.turn = self.turn.wrapping_add(1);
        let turn = self.turn;
        let running = &mut self.running;
        let mut lanes: Vec<_> = self
            .lanes
            .iter_mut()
            .enumerate()
            .filter(|(_, lane)| lane.is_open)
            .map(|(at, lane)| (at, Box::pin(lane.step())))
            .collect();
        if lanes.is_empty() && running.is_empty() {
            return Step::Ended;
        }
        poll_fn(|cx| {
            // The metadata requests take their turn as one more socket.
            let sources = lanes.len() + 1;
            for offset in 0..sources {
                let source = turn.wrapping_add(offset) % sources;
                if let Some((at, lane)) = lanes.get_mut(source) {
                    if let Poll::Ready(step) = lane.as_mut().poll(cx) {
                        return Poll::Ready(Step::Lane(*at, step));
                    }
                    continue;
                }
                let done = running.iter_mut().enumerate().find_map(|(at, fetch)| {
                    match fetch.as_mut().poll(cx) {
                        Poll::Ready(fetched) => Some((at, fetched)),
                        Poll::Pending => None,
                    }
                });
                if let Some((at, fetched)) = done {
                    drop(running.swap_remove(at));
                    return Poll::Ready(Step::Fetched(fetched));
                }
            }
            Poll::Pending
        })
        .await
    }

    fn receive(&mut self, at: usize, length: usize, from: SocketAddr) {
        let Some(lane) = self.lanes.get(at) else {
            return;
        };
        if !is_dialable(from.ip()) {
            return;
        }
        // The buffer has room for one byte more than is ever read, so what was
        // cut off is seen to be too large.
        let datagram = lane.buffer.get(..length);
        match lane.kind.protocol() {
            // RFC 6762 section 6: an answer from any other port is ignored.
            Protocol::Mdns if from.port() != MDNS_PORT => {}
            Protocol::Mdns => {
                match datagram.map_or(Err(MdnsRefused::TooLarge), mdns::parse_response) {
                    Ok(records) => self.take_records(at, records, from),
                    Err(MdnsRefused::Query) => {}
                    Err(_) => count(&mut self.notes.datagrams_refused),
                }
            }
            Protocol::WsDiscovery => {
                match datagram.map_or(Err(WsdRefused::TooLarge), wsd::parse_message) {
                    Ok(message) => self.take_message(at, message, from),
                    Err(WsdRefused::OtherAction) => {}
                    Err(_) => count(&mut self.notes.datagrams_refused),
                }
            }
        }
    }

    fn take_records(&mut self, at: usize, records: Vec<MdnsRecord>, from: SocketAddr) {
        let learned = self.services.learn(records, scope_id(from));
        for _ in 0..learned.dropped {
            count(&mut self.notes.servers_dropped);
        }
        for claim in learned.claims {
            self.claim(claim);
        }
        if learned.missing.is_empty() {
            return;
        }
        if let Some(lane) = self.lanes.get_mut(at)
            && lane.follow_ups.len() < MAX_WAITING
            && first_time(&mut self.asked_mdns, from)
        {
            lane.follow_ups
                .push_back(mdns::follow_up_query(&learned.missing));
        }
    }

    fn take_message(&mut self, at: usize, message: WsdMessage, from: SocketAddr) {
        // An answer to somebody else's question, or to none, is not used.
        let (targets, may_resolve) = match message {
            WsdMessage::ProbeMatches {
                relates_to,
                targets,
            } => {
                let is_ours = relates_to.is_some_and(|id| {
                    self.lanes
                        .get(at)
                        .is_some_and(|lane| lane.probes.contains(&id))
                });
                if !is_ours {
                    return;
                }
                (targets, true)
            }
            WsdMessage::ResolveMatches {
                relates_to,
                targets,
            } => {
                if !relates_to.is_some_and(|id| self.resolves.contains(&id)) {
                    return;
                }
                (targets, false)
            }
            WsdMessage::Hello { target } => (vec![target], true),
        };
        for target in targets {
            self.take_target(at, target, may_resolve, from);
        }
    }

    fn take_target(&mut self, at: usize, target: WsdTarget, may_resolve: bool, from: SocketAddr) {
        match target.kind {
            WsdKind::Other => return,
            WsdKind::Computer => self.claim(wsd_claim(from, &target.endpoint)),
            // Its metadata tells.
            WsdKind::Unstated => {}
        }
        if self.metadata.is_none() {
            return;
        }
        let usable = target
            .xaddrs
            .iter()
            .find_map(|xaddr| wsd::accept_xaddr(xaddr, from).ok());
        if let Some((address, path)) = usable {
            if first_time(&mut self.asked_metadata, from) {
                let body = wsd::build_get(
                    self.ids.next(),
                    self.client,
                    &target.endpoint,
                    target.version,
                );
                self.waiting.push_back(Fetch {
                    from,
                    endpoint: target.endpoint,
                    request: MetadataRequest {
                        address,
                        path,
                        content_type: wsd::CONTENT_TYPE,
                        body,
                        max_response: wsd::MAX_METADATA,
                    },
                });
            }
        } else if target.xaddrs.is_empty()
            && may_resolve
            && let Some(lane) = self.lanes.get_mut(at)
            && lane.follow_ups.len() < MAX_WAITING
            && first_time(&mut self.asked_wsd, from)
        {
            let id = self.ids.next();
            self.resolves.insert(id);
            lane.follow_ups
                .push_back(wsd::build_resolve(id, &target.endpoint, target.version));
        }
    }

    fn start_fetches(&mut self) {
        while self.running.len() < MAX_FETCHES
            && let Some(metadata) = &self.metadata
            && let Some(fetch) = self.waiting.pop_front()
        {
            let metadata = Arc::clone(metadata);
            // Kept across calls of `next`, so dropping one of those does not
            // end the request.
            self.running.push(Box::pin(async move {
                Fetched {
                    result: metadata.post(&fetch.request).await,
                    from: fetch.from,
                    endpoint: fetch.endpoint,
                }
            }));
        }
    }

    fn take_metadata(&mut self, fetched: Fetched) {
        let read = fetched
            .result
            .ok()
            .and_then(|body| wsd::parse_metadata(&body).ok());
        let Some(read) = read else {
            count(&mut self.notes.metadata_refused);
            return;
        };
        if !read.is_computer {
            return;
        }
        let own = read.computer.map(|name| (NameRank::Own, name));
        let friendly = read.friendly_name.map(|name| (NameRank::Friendly, name));
        self.claim(Claim {
            name: own.or(friendly),
            workgroup: read.membership,
            ..wsd_claim(fetched.from, &fetched.endpoint)
        });
    }

    fn claim(&mut self, claim: Claim) {
        match self.servers.claim(claim) {
            Ok(()) => {}
            Err(Full) => count(&mut self.notes.servers_dropped),
        }
    }

    fn note_fault(&mut self, at: usize, step: SocketStep, why: SocketRefused) {
        let Some(lane) = self.lanes.get_mut(at) else {
            return;
        };
        match step {
            SocketStep::Send => {}
            SocketStep::Receive => lane.is_open = false,
        }
        let fault = SocketFault {
            kind: lane.kind,
            step,
            why,
        };
        let faults = &mut self.notes.socket_faults;
        if faults.len() < MAX_FAULTS && !faults.contains(&fault) {
            faults.push(fault);
        }
    }
}

fn count(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

/// Whether this sender has not been in the set, with room to remember it.
fn first_time(asked: &mut BTreeSet<Address>, from: SocketAddr) -> bool {
    asked.len() < MAX_SERVERS && asked.insert(Address::new(from.ip(), scope_id(from)))
}

fn scope_id(address: SocketAddr) -> u32 {
    match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => address.scope_id(),
    }
}

fn wsd_claim(from: SocketAddr, endpoint: &EndpointAddress) -> Claim {
    Claim {
        addresses: vec![Address::new(from.ip(), scope_id(from))],
        port: None,
        name: None,
        workgroup: None,
        endpoint: Some(endpoint.clone()),
        via: Via::WsDiscovery,
    }
}

enum Protocol {
    Mdns,
    WsDiscovery,
}

impl SocketKind {
    fn protocol(self) -> Protocol {
        match self {
            Self::MdnsV4 | Self::MdnsV6 => Protocol::Mdns,
            Self::WsDiscoveryV4 | Self::WsDiscoveryV6 => Protocol::WsDiscovery,
        }
    }
}

/// One socket, with what is still to be sent on it.
struct Lane {
    kind: SocketKind,
    socket: Box<dyn DiscoverySocket>,
    buffer: Vec<u8>,
    question: Option<Vec<u8>>,
    follow_ups: VecDeque<Vec<u8>>,
    /// The ids of the newest probes sent here.
    probes: VecDeque<MessageId>,
    is_open: bool,
}

enum LaneStep {
    /// A datagram of this length is in the buffer.
    Received(usize, SocketAddr),
    SendRefused(SocketRefused),
    ReceiveRefused(SocketRefused),
}

impl Lane {
    fn new(kind: SocketKind, socket: Box<dyn DiscoverySocket>) -> Self {
        let limit = match kind.protocol() {
            Protocol::Mdns => mdns::MAX_DATAGRAM,
            Protocol::WsDiscovery => wsd::MAX_DATAGRAM,
        };
        Self {
            kind,
            socket,
            buffer: vec![0; limit + 1],
            question: None,
            follow_ups: VecDeque::new(),
            probes: VecDeque::new(),
            is_open: true,
        }
    }

    /// Sends what is waiting, then receives one datagram.
    ///
    /// cancel: safe. A datagram leaves the queue only once it is sent.
    async fn step(&mut self) -> LaneStep {
        let group = self.kind.group();
        if let Some(question) = &self.question {
            let sent = self.socket.send_to(question, group).await;
            self.question = None;
            if let Err(why) = sent {
                return LaneStep::SendRefused(why);
            }
        }
        while let Some(follow_up) = self.follow_ups.front() {
            let sent = self.socket.send_to(follow_up, group).await;
            self.follow_ups.pop_front();
            if let Err(why) = sent {
                return LaneStep::SendRefused(why);
            }
        }
        match self.socket.recv_from(&mut self.buffer).await {
            Ok((length, from)) => LaneStep::Received(length, from),
            Err(why) => LaneStep::ReceiveRefused(why),
        }
    }
}

enum Step {
    Lane(usize, LaneStep),
    Fetched(Fetched),
    Ended,
}

struct Fetch {
    from: SocketAddr,
    endpoint: EndpointAddress,
    request: MetadataRequest,
}

struct Fetched {
    from: SocketAddr,
    endpoint: EndpointAddress,
    result: Result<Vec<u8>, FetchRefused>,
}

/// Message ids, all from the caller's random bytes.
struct MessageIds {
    seed: [u8; 16],
    made: u64,
}

impl MessageIds {
    fn next(&mut self) -> MessageId {
        self.made = self.made.wrapping_add(1);
        let mut input = self.seed.to_vec();
        input.extend_from_slice(&self.made.to_be_bytes());
        let mut id = [0; 16];
        for (to, from) in id.iter_mut().zip(digest::digest(&SHA256, &input).as_ref()) {
            *to = *from;
        }
        MessageId::from_random(id)
    }
}

/// The mDNS records that matter, joined up across datagrams.
#[derive(Default)]
struct Services {
    /// By the key of the instance's name.
    instances: BTreeMap<Vec<u8>, Instance>,
    /// By the key of the host's name. Only hosts that an instance is on.
    hosts: BTreeMap<Vec<u8>, Vec<Address>>,
}

struct Instance {
    name: DnsName,
    service: Option<Service>,
}

struct Service {
    host: DnsName,
    port: u16,
}

#[derive(Default)]
struct Learned {
    claims: Vec<Claim>,
    /// What this datagram should have told and did not.
    missing: Vec<MdnsQuestion>,
    /// Instances there was no room for.
    dropped: usize,
}

impl Services {
    /// The first SRV of an instance stands for the whole run.
    fn learn(&mut self, records: Vec<MdnsRecord>, scope_id: u32) -> Learned {
        let mut learned = Learned::default();
        let mut named = BTreeSet::new();
        // An instance has several records here and is dropped once.
        let mut dropped = BTreeSet::new();
        let mut addresses = Vec::new();
        for record in records {
            let (instance, service) = match record {
                MdnsRecord::Instance { instance } => (instance, None),
                MdnsRecord::Service {
                    instance,
                    host,
                    port,
                } => (instance, Some(Service { host, port })),
                MdnsRecord::Text { .. } => continue,
                MdnsRecord::Address { host, address } => {
                    addresses.push((host.key(), Address::new(address, scope_id)));
                    continue;
                }
            };
            let key = instance.key();
            if !self.instances.contains_key(&key) && self.instances.len() >= MAX_SERVERS {
                dropped.insert(key);
                continue;
            }
            let known = self.instances.entry(key.clone()).or_insert(Instance {
                name: instance,
                service: None,
            });
            if known.service.is_none()
                && let Some(service) = service
            {
                self.hosts.entry(service.host.key()).or_default();
                known.service = Some(service);
            }
            named.insert(key);
        }
        learned.dropped = dropped.len();
        // Addresses come last in a datagram or first, so they wait until every
        // host in it is known.
        let mut moved = BTreeSet::new();
        for (key, address) in addresses {
            if let Some(known) = self.hosts.get_mut(&key)
                && known.len() < MAX_ADDRESSES
                && !known.contains(&address)
            {
                known.push(address);
                moved.insert(key);
            }
        }
        for (key, instance) in &self.instances {
            let is_named = named.contains(key);
            let Some(service) = &instance.service else {
                if is_named {
                    learned.missing.push(MdnsQuestion::Service {
                        instance: instance.name.clone(),
                    });
                }
                continue;
            };
            let host = service.host.key();
            if !is_named && !moved.contains(&host) {
                continue;
            }
            match self.hosts.get(&host) {
                Some(addresses) if !addresses.is_empty() => learned.claims.push(Claim {
                    addresses: addresses.clone(),
                    port: Some(service.port),
                    name: ServerName::from_bytes(instance.name.first_label())
                        .ok()
                        .map(|name| (NameRank::Own, name)),
                    workgroup: None,
                    endpoint: None,
                    via: Via::Mdns,
                }),
                Some(_) | None => learned.missing.push(MdnsQuestion::Addresses {
                    host: service.host.clone(),
                }),
            }
        }
        learned
    }
}
