//! Whole discovery runs, over sockets that live in memory.
//!
//! The datagrams are built here from the specifications and from what the
//! responders' source code sends. None is a capture.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use smb_share::discovery::mdns::MdnsReply;
use smb_share::discovery::{
    Discovery, DiscoveryOptions, DiscoverySocket, FetchRefused, Found, MAX_ADDRESSES, MAX_SERVERS,
    Membership, MetadataFetch, MetadataRequest, SocketFault, SocketKind, SocketRefused, SocketStep,
    Via,
};

const UUID: &str = "urn:uuid:4c4c4544-0051-4e10-8057-b7c04f4e3232";

/// The far end of a socket in memory.
#[derive(Clone, Default)]
struct Wire(Arc<Mutex<WireState>>);

#[derive(Default)]
struct WireState {
    sent: Vec<(Vec<u8>, SocketAddr)>,
    inbox: VecDeque<Result<(Vec<u8>, SocketAddr), SocketRefused>>,
    sends_wait: bool,
    refuse_sends: Option<SocketRefused>,
}

impl Wire {
    fn deliver(&self, datagram: &[u8], from: &str) {
        let from = from.parse().unwrap();
        let datagram = Ok((datagram.to_vec(), from));
        self.0.lock().unwrap().inbox.push_back(datagram);
    }

    fn fail(&self, why: SocketRefused) {
        self.0.lock().unwrap().inbox.push_back(Err(why));
    }

    /// What was sent since the last call. All of it went to the group.
    fn take_sent(&self, kind: SocketKind) -> Vec<Vec<u8>> {
        let sent = std::mem::take(&mut self.0.lock().unwrap().sent);
        sent.into_iter()
            .map(|(datagram, to)| {
                assert_eq!(to, kind.group());
                datagram
            })
            .collect()
    }
}

struct WireSocket(Wire);

#[async_trait]
impl DiscoverySocket for WireSocket {
    async fn send_to(&mut self, datagram: &[u8], to: SocketAddr) -> Result<(), SocketRefused> {
        poll_fn(|_| {
            let mut state = self.0.0.lock().unwrap();
            if state.sends_wait {
                return Poll::Pending;
            }
            if let Some(why) = state.refuse_sends {
                return Poll::Ready(Err(why));
            }
            state.sent.push((datagram.to_vec(), to));
            Poll::Ready(Ok(()))
        })
        .await
    }

    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), SocketRefused> {
        poll_fn(|_| match self.0.0.lock().unwrap().inbox.pop_front() {
            Some(Ok((datagram, from))) => {
                let length = datagram.len().min(buf.len());
                buf[..length].copy_from_slice(&datagram[..length]);
                Poll::Ready(Ok((length, from)))
            }
            Some(Err(why)) => Poll::Ready(Err(why)),
            None => Poll::Pending,
        })
        .await
    }
}

/// Answers metadata requests by address. One without an answer stays open.
#[derive(Clone, Default)]
struct Web(Arc<Mutex<WebState>>);

#[derive(Default)]
struct WebState {
    asked: Vec<MetadataRequest>,
    answers: BTreeMap<SocketAddr, Result<Vec<u8>, FetchRefused>>,
}

impl Web {
    fn answer(&self, address: &str, answer: Result<Vec<u8>, FetchRefused>) {
        let address = address.parse().unwrap();
        self.0.lock().unwrap().answers.insert(address, answer);
    }

    fn asked(&self) -> Vec<MetadataRequest> {
        self.0.lock().unwrap().asked.clone()
    }
}

#[async_trait]
impl MetadataFetch for Web {
    async fn post(&self, request: &MetadataRequest) -> Result<Vec<u8>, FetchRefused> {
        self.0.lock().unwrap().asked.push(request.clone());
        poll_fn(
            |_| match self.0.lock().unwrap().answers.get(&request.address) {
                Some(answer) => Poll::Ready(answer.clone()),
                None => Poll::Pending,
            },
        )
        .await
    }
}

fn options() -> DiscoveryOptions {
    DiscoveryOptions::new([7; 16])
}

fn with_web(web: &Web) -> DiscoveryOptions {
    DiscoveryOptions {
        metadata: Some(Arc::new(web.clone())),
        ..options()
    }
}

fn run(kinds: &[SocketKind], options: DiscoveryOptions) -> (Discovery, Vec<Wire>) {
    let wires: Vec<Wire> = kinds.iter().map(|_| Wire::default()).collect();
    let sockets = kinds
        .iter()
        .zip(&wires)
        .map(|(kind, wire)| {
            let socket: Box<dyn DiscoverySocket> = Box::new(WireSocket(wire.clone()));
            (*kind, socket)
        })
        .collect();
    (Discovery::run(sockets, options), wires)
}

fn mdns() -> (Discovery, Wire) {
    let (discovery, wires) = run(&[SocketKind::MdnsV4], options());
    (discovery, wires[0].clone())
}

/// Polls one call of `next` once and drops it.
fn poll_next(discovery: &mut Discovery) -> Poll<Option<Found>> {
    pin!(discovery.next()).poll(&mut Context::from_waker(Waker::noop()))
}

/// Everything there is to learn from what has arrived, each piece from a call
/// of its own. The last call is always dropped while it waits.
fn learn(discovery: &mut Discovery) -> Vec<Found> {
    let mut found = Vec::new();
    while let Poll::Ready(next) = poll_next(discovery) {
        found.push(next.expect("a socket is still open"));
    }
    found
}

fn addresses(found: &Found) -> Vec<String> {
    found.addresses.iter().map(ToString::to_string).collect()
}

fn name(found: &Found) -> Option<&str> {
    found.name.as_ref().map(|name| name.as_str())
}

const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const NSEC: u16 = 47;

fn dns_name(labels: &[&str]) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in labels {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn record(name: &[&str], kind: u16, rdata: &[u8]) -> Vec<u8> {
    let mut bytes = dns_name(name);
    bytes.extend_from_slice(&kind.to_be_bytes());
    // Shared records do not flush caches, unique ones do.
    let class: u16 = if kind == PTR { 1 } else { 0x8001 };
    bytes.extend_from_slice(&class.to_be_bytes());
    bytes.extend_from_slice(&120u32.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(rdata);
    bytes
}

fn ptr(instance: &str) -> Vec<u8> {
    record(
        &["_smb", "_tcp", "local"],
        PTR,
        &dns_name(&[instance, "_smb", "_tcp", "local"]),
    )
}

fn srv(instance: &str, host: &str, port: u16) -> Vec<u8> {
    let mut rdata = vec![0; 4];
    rdata.extend_from_slice(&port.to_be_bytes());
    rdata.extend_from_slice(&dns_name(&[host, "local"]));
    record(&[instance, "_smb", "_tcp", "local"], SRV, &rdata)
}

fn address(host: &str, address: &str) -> Vec<u8> {
    match address.parse().unwrap() {
        std::net::IpAddr::V4(ip) => record(&[host, "local"], 1, &ip.octets()),
        std::net::IpAddr::V6(ip) => record(&[host, "local"], 28, &ip.octets()),
    }
}

/// A response with some answers and the rest as additional records.
fn response(answers: &[Vec<u8>], additional: &[Vec<u8>]) -> Vec<u8> {
    let mut message = vec![0, 0, 0x84, 0, 0, 0];
    message.extend_from_slice(&u16::try_from(answers.len()).unwrap().to_be_bytes());
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&u16::try_from(additional.len()).unwrap().to_be_bytes());
    message.extend(answers.iter().chain(additional).flatten());
    message
}

/// A server that tells everything at once.
fn complete(instance: &str, host: &str, port: u16, ip: &str) -> Vec<u8> {
    response(
        &[ptr(instance)],
        &[srv(instance, host, port), address(host, ip)],
    )
}

/// The text of an element in a message this crate sent.
fn element(message: &[u8], tag: &str) -> String {
    let text = String::from_utf8(message.to_vec()).unwrap();
    let (_, rest) = text.split_once(&format!("<{tag}>")).unwrap();
    rest.split_once(&format!("</{tag}>")).unwrap().0.to_owned()
}

fn soap(action: &str, relates_to: &str, body: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope
 xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
 xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07"><soap:Header>
<wsa:Action>{action}</wsa:Action><wsa:RelatesTo>{relates_to}</wsa:RelatesTo></soap:Header>
<soap:Body>{body}</soap:Body></soap:Envelope>"#
    )
    .into_bytes()
}

/// `kind` is Probe or Resolve.
fn matches(kind: &str, relates_to: &str, endpoint: &str, types: &str, xaddrs: &str) -> Vec<u8> {
    soap(
        &format!("http://schemas.xmlsoap.org/ws/2005/04/discovery/{kind}Matches"),
        relates_to,
        &format!(
            "<wsd:{kind}Matches><wsd:{kind}Match><wsa:EndpointReference><wsa:Address>{endpoint}\
             </wsa:Address></wsa:EndpointReference>{types}<wsd:XAddrs>{xaddrs}</wsd:XAddrs>\
             </wsd:{kind}Match></wsd:{kind}Matches>"
        ),
    )
}

const COMPUTER: &str = "<wsd:Types>wsdp:Device pub:Computer</wsd:Types>";

fn metadata(computer: &str) -> Vec<u8> {
    let devices = "http://schemas.xmlsoap.org/ws/2006/02/devprof";
    soap(
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse",
        "",
        &format!(
            r#"<wsx:Metadata><wsx:MetadataSection Dialect="{devices}/ThisDevice"><wsdp:ThisDevice>
<wsdp:FriendlyName>A device</wsdp:FriendlyName></wsdp:ThisDevice></wsx:MetadataSection>
<wsx:MetadataSection Dialect="{devices}/Relationship"><wsdp:Relationship Type="{devices}/host">
<wsdp:Host><wsdp:Types>pub:Computer</wsdp:Types><pub:Computer>{computer}</pub:Computer>
</wsdp:Host></wsdp:Relationship></wsx:MetadataSection></wsx:Metadata>"#
        ),
    )
}

/// A run with one WS-Discovery socket that has asked, and its probe's id.
fn probed(options: DiscoveryOptions) -> (Discovery, Wire, String) {
    let (mut discovery, wires) = run(&[SocketKind::WsDiscoveryV4], options);
    assert!(poll_next(&mut discovery).is_pending());
    let sent = wires[0].take_sent(SocketKind::WsDiscoveryV4);
    assert_eq!(sent.len(), 1);
    (
        discovery,
        wires[0].clone(),
        element(&sent[0], "wsa:MessageID"),
    )
}

#[test]
fn a_run_can_move_between_threads() {
    fn is_send<T: Send>(_: &T) {}
    let (mut discovery, _) = mdns();
    is_send(&discovery);
    is_send(&discovery.next());
}

#[test]
fn samba_with_avahi_is_found_from_one_answer() {
    let (mut discovery, wire) = mdns();
    let answer = response(
        &[ptr("NAS")],
        &[
            srv("NAS", "nas", 445),
            record(&["NAS", "_smb", "_tcp", "local"], TXT, &[0]),
            address("nas", "192.168.1.20"),
            address("nas", "fe80::20"),
        ],
    );
    wire.deliver(&answer, "192.168.1.20:5353");
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(name(&found[0]), Some("NAS"));
    assert_eq!(addresses(&found[0]), ["192.168.1.20", "fe80::20"]);
    assert_eq!((found[0].port, found[0].via), (445, Via::Mdns));
    // The query and nothing after it.
    assert_eq!(wire.take_sent(SocketKind::MdnsV4).len(), 1);
}

#[test]
fn a_mac_is_found_among_its_other_records() {
    let (mut discovery, wires) = run(&[SocketKind::MdnsV6], options());
    let instance = "Living Room Mac";
    let host = "Living-Room-Mac";
    let answer = response(
        &[ptr(instance)],
        &[
            srv(instance, host, 445),
            record(
                &[instance, "_device-info", "_tcp", "local"],
                TXT,
                b"\x03a=b",
            ),
            address(host, "fe80::a"),
            address(host, "192.168.1.30"),
            address(host, "fd00::a"),
            record(&[host, "local"], NSEC, b"\xc0\x0c\x00\x04\x40\x00\x00\x08"),
        ],
    );
    wires[0].deliver(&answer, "[fe80::a%6]:5353");
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(name(&found[0]), Some(instance));
    assert_eq!(addresses(&found[0]), ["fe80::a", "192.168.1.30", "fd00::a"]);
    assert_eq!(found[0].scope_id, 6);
}

#[test]
fn a_nas_that_tells_little_is_asked_once_more() {
    let (mut discovery, wire) = mdns();
    let from = "192.168.1.40:5353";
    wire.deliver(&response(&[ptr("store")], &[]), from);
    assert_eq!(learn(&mut discovery), []);
    let sent = wire.take_sent(SocketKind::MdnsV4);
    assert_eq!(sent.len(), 2);
    // One question, for the SRV record.
    assert_eq!(sent[1][4..6], [0, 1]);
    let question = dns_name(&["store", "_smb", "_tcp", "local"]);
    assert_eq!(sent[1][12..12 + question.len()], question);
    assert_eq!(sent[1][12 + question.len()..], [0, 33, 0, 1]);

    // The rest comes in two datagrams, and nothing else is asked.
    wire.deliver(&response(&[srv("store", "store", 1445)], &[]), from);
    assert_eq!(learn(&mut discovery), []);
    wire.deliver(&response(&[address("store", "192.168.1.40")], &[]), from);
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].port, 1445);
    assert_eq!(wire.take_sent(SocketKind::MdnsV4), Vec::<Vec<u8>>::new());
}

#[test]
fn each_source_is_asked_one_follow_up_at_most() {
    let (mut discovery, wire) = mdns();
    for round in 0..10 {
        for host in 1..=3 {
            let answer = response(&[ptr(&format!("s{round}-{host}"))], &[]);
            wire.deliver(&answer, &format!("10.0.0.{host}:5353"));
        }
    }
    assert_eq!(learn(&mut discovery), []);
    // The browse query, and one for each of the three.
    assert_eq!(wire.take_sent(SocketKind::MdnsV4).len(), 1 + 3);
}

#[test]
fn a_query_is_never_answered_and_other_ports_are_not_heard() {
    let (mut discovery, wire) = mdns();
    assert_eq!(learn(&mut discovery), []);
    let query = wire.take_sent(SocketKind::MdnsV4).remove(0);
    wire.deliver(&query, "10.0.0.1:5353");
    wire.deliver(&complete("a", "a", 445, "10.0.0.1"), "10.0.0.1:5354");
    wire.deliver(&complete("a", "a", 445, "10.0.0.1"), "224.0.0.1:5353");
    assert_eq!(learn(&mut discovery), []);
    assert_eq!(wire.take_sent(SocketKind::MdnsV4), Vec::<Vec<u8>>::new());
    assert_eq!(discovery.notes().datagrams_refused, 0);
}

#[test]
fn unreadable_datagrams_are_counted_and_passed_over() {
    let kinds = [SocketKind::MdnsV4, SocketKind::WsDiscoveryV4];
    let (mut discovery, wires) = run(&kinds, options());
    wires[0].deliver(&[0; 3], "10.0.0.1:5353");
    let mut large = complete("a", "a", 445, "10.0.0.1");
    large.resize(20_000, 0);
    wires[0].deliver(&large, "10.0.0.1:5353");
    wires[1].deliver(b"<!DOCTYPE a><a/>", "10.0.0.1:3702");
    wires[1].deliver(&[b' '; 40_000], "10.0.0.1:3702");
    wires[0].deliver(&complete("b", "b", 445, "10.0.0.2"), "10.0.0.2:5353");
    assert_eq!(learn(&mut discovery).len(), 1);
    assert_eq!(discovery.notes().datagrams_refused, 4);
}

#[test]
fn windows_is_found_and_then_named() {
    let web = Web::default();
    let (mut discovery, wire, probe) = probed(with_web(&web));
    let xaddrs = "http://[fe80::5]:5357/x http://192.168.1.5:5357/abc/";
    let answer = matches("Probe", &probe, UUID, COMPUTER, xaddrs);
    // SOAP over UDP sends everything more than once.
    wire.deliver(&answer, "192.168.1.5:3702");
    wire.deliver(&answer, "192.168.1.5:3702");
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(name(&found[0]), None);
    assert_eq!(addresses(&found[0]), ["192.168.1.5"]);
    assert_eq!((found[0].port, found[0].via), (445, Via::WsDiscovery));

    let asked = web.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].address, "192.168.1.5:5357".parse().unwrap());
    assert_eq!(asked[0].path.as_str(), "/abc/");
    assert_eq!(element(&asked[0].body, "wsa:To"), UUID);

    web.answer("192.168.1.5:5357", Ok(metadata("DESKTOP/Workgroup:HOME")));
    let named = learn(&mut discovery);
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].id, found[0].id);
    assert_eq!(name(&named[0]), Some("DESKTOP"));
    let Some(Membership::Workgroup(group)) = &named[0].workgroup else {
        panic!("{:?}", named[0].workgroup);
    };
    assert_eq!(group.as_str(), "HOME");
}

#[test]
fn a_server_that_leaves_out_its_address_is_asked_for_it_once() {
    let web = Web::default();
    web.answer("10.0.0.9:5357", Ok(metadata("NAS/Workgroup:HOME")));
    let (mut discovery, wire, probe) = probed(with_web(&web));
    for _ in 0..3 {
        let answer = matches("Probe", &probe, UUID, COMPUTER, "");
        wire.deliver(&answer, "10.0.0.9:3702");
    }
    assert_eq!(learn(&mut discovery).len(), 1);
    let sent = wire.take_sent(SocketKind::WsDiscoveryV4);
    assert_eq!(sent.len(), 1);
    assert_eq!(element(&sent[0], "wsa:Address"), UUID);
    let resolve = element(&sent[0], "wsa:MessageID");
    assert_ne!(resolve, probe);

    let xaddr = "http://10.0.0.9:5357/x";
    // An answer to somebody else's question is not taken.
    let stray = matches("Resolve", &probe, UUID, COMPUTER, xaddr);
    wire.deliver(&stray, "10.0.0.9:3702");
    assert_eq!(learn(&mut discovery), []);
    let answer = matches("Resolve", &resolve, UUID, COMPUTER, xaddr);
    wire.deliver(&answer, "10.0.0.9:3702");
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(name(&found[0]), Some("NAS"));
}

#[test]
fn a_hostile_address_leaves_the_server_without_a_name() {
    let huge = format!("http://10.0.0.1:5357/{}", "a".repeat(4000));
    for xaddrs in [
        "http://nas.example.com:5357/x",
        "http://10.0.0.2:5357/x",
        "http://127.0.0.1:5357/x",
        "https://10.0.0.1:5358/x",
        "http://10.0.0.1:22/x",
        &huge,
    ] {
        let web = Web::default();
        let (mut discovery, wire, probe) = probed(with_web(&web));
        let answer = matches("Probe", &probe, UUID, COMPUTER, xaddrs);
        wire.deliver(&answer, "10.0.0.1:3702");
        let found = learn(&mut discovery);
        assert_eq!(found.len(), 1);
        assert_eq!(addresses(&found[0]), ["10.0.0.1"]);
        assert_eq!(name(&found[0]), None);
        assert_eq!(web.asked(), [], "{xaddrs}");
    }
}

#[test]
fn only_computers_that_answer_this_run_are_reported() {
    let web = Web::default();
    let (mut discovery, wire, probe) = probed(with_web(&web));
    let printer = "<wsd:Types>wsdp:Device</wsd:Types>";
    let xaddr = "http://10.0.0.1:5357/x";
    let answer = matches("Probe", &probe, UUID, printer, xaddr);
    wire.deliver(&answer, "10.0.0.1:3702");
    let answer = matches("Probe", UUID, UUID, COMPUTER, xaddr);
    wire.deliver(&answer, "10.0.0.1:3702");
    assert_eq!(learn(&mut discovery), []);
    assert_eq!(web.asked(), []);

    // One that gives no types is reported once its metadata says it is one.
    web.answer("10.0.0.1:5357", Ok(metadata("PC\\Domain:corp")));
    let answer = matches("Probe", &probe, UUID, "", xaddr);
    wire.deliver(&answer, "10.0.0.1:3702");
    let found = learn(&mut discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(name(&found[0]), Some("PC"));
    assert!(
        matches!(&found[0].workgroup, Some(Membership::Domain(name)) if name.as_str() == "corp")
    );
}

#[test]
fn an_announcement_is_enough() {
    let (mut discovery, wire, _) = probed(options());
    let hello = soap(
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello",
        "",
        &format!(
            "<wsd:Hello><wsa:EndpointReference><wsa:Address>{UUID}</wsa:Address>\
             </wsa:EndpointReference>{COMPUTER}</wsd:Hello>"
        ),
    );
    wire.deliver(&hello, "10.0.0.1:3702");
    assert_eq!(learn(&mut discovery).len(), 1);
}

#[test]
fn both_protocols_make_one_server() {
    let kinds = [
        SocketKind::MdnsV4,
        SocketKind::WsDiscoveryV4,
        SocketKind::WsDiscoveryV6,
    ];
    let (mut discovery, wires) = run(&kinds, options());
    assert_eq!(learn(&mut discovery), []);
    let probe = |at: usize| element(&wires[at].take_sent(kinds[at])[0], "wsa:MessageID");
    let (v4, v6) = (probe(1), probe(2));
    // A server drops a second message that has an id it has seen.
    assert_ne!(v4, v6);

    let answer = matches("Probe", &v4, UUID, COMPUTER, "");
    wires[1].deliver(&answer, "192.168.1.20:3702");
    let first = learn(&mut discovery);
    // The same endpoint over IPv6 shares no address, and is the same server.
    let answer = matches("Probe", &v6, UUID, COMPUTER, "");
    wires[2].deliver(&answer, "[fe80::20%3]:3702");
    let second = learn(&mut discovery);
    let answer = complete("NAS", "nas", 445, "192.168.1.20");
    wires[0].deliver(&answer, "192.168.1.20:5353");
    let third = learn(&mut discovery);

    for found in [&first, &second, &third] {
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, first[0].id);
    }
    assert_eq!(addresses(&third[0]), ["192.168.1.20", "fe80::20"]);
    assert_eq!(third[0].scope_id, 3);
    assert_eq!(third[0].via, Via::Both);
    assert_eq!(name(&third[0]), Some("NAS"));
}

#[test]
fn servers_past_the_cap_are_dropped_and_counted() {
    let (mut discovery, wire) = mdns();
    let mut reported = 0;
    for number in 0..MAX_SERVERS + 10 {
        let ip = format!("10.1.{}.{}", number / 250, number % 250 + 1);
        let server = format!("s{number}");
        let answer = complete(&server, &server, 445, &ip);
        wire.deliver(&answer, &format!("{ip}:5353"));
        reported += learn(&mut discovery).len();
    }
    assert_eq!(reported, MAX_SERVERS);
    assert_eq!(discovery.notes().servers_dropped, 10);
}

#[test]
fn one_server_keeps_eight_addresses() {
    let (mut discovery, wire) = mdns();
    let ips: Vec<_> = (1..=20)
        .map(|last| address("a", &format!("10.0.0.{last}")))
        .collect();
    let answer = response(&[ptr("a"), srv("a", "a", 445)], &ips);
    wire.deliver(&answer, "10.0.0.1:5353");
    let found = learn(&mut discovery);
    assert_eq!(found[0].addresses.len(), MAX_ADDRESSES);
}

#[test]
fn a_dropped_call_loses_nothing_and_repeats_nothing() {
    let web = Web::default();
    let kinds = [SocketKind::MdnsV4, SocketKind::WsDiscoveryV4];
    let (mut discovery, wires) = run(&kinds, with_web(&web));
    // Dropped while both sockets are still sending.
    wires[0].0.lock().unwrap().sends_wait = true;
    wires[1].0.lock().unwrap().sends_wait = true;
    for _ in 0..3 {
        assert!(poll_next(&mut discovery).is_pending());
    }
    // Then while one of them is.
    wires[1].0.lock().unwrap().sends_wait = false;
    for _ in 0..3 {
        assert!(poll_next(&mut discovery).is_pending());
    }
    wires[0].0.lock().unwrap().sends_wait = false;
    for _ in 0..3 {
        assert!(poll_next(&mut discovery).is_pending());
    }
    assert_eq!(wires[0].take_sent(kinds[0]).len(), 1);
    let probes = wires[1].take_sent(kinds[1]);
    assert_eq!(probes.len(), 1);

    // Then while a metadata request is running.
    let probe = element(&probes[0], "wsa:MessageID");
    let answer = matches("Probe", &probe, UUID, COMPUTER, "http://10.0.0.1:5357/x");
    wires[1].deliver(&answer, "10.0.0.1:3702");
    assert_eq!(learn(&mut discovery).len(), 1);
    for _ in 0..3 {
        assert!(poll_next(&mut discovery).is_pending());
    }
    web.answer("10.0.0.1:5357", Ok(metadata("NAS")));
    assert_eq!(name(&learn(&mut discovery)[0]), Some("NAS"));
    assert_eq!(web.asked().len(), 1);
}

#[test]
fn a_resend_asks_again_and_reports_only_news() {
    let kinds = [SocketKind::MdnsV4, SocketKind::WsDiscoveryV4];
    let unicast = DiscoveryOptions {
        mdns_reply: MdnsReply::Unicast,
        ..options()
    };
    let (mut discovery, wires) = run(&kinds, unicast);
    let answer = complete("a", "a", 445, "10.0.0.1");
    wires[0].deliver(&answer, "10.0.0.1:5353");
    assert_eq!(learn(&mut discovery).len(), 1);
    let first = [0, 1].map(|at: usize| wires[at].take_sent(kinds[at]).remove(0));

    // Asked for twice before it is sent, it is sent once.
    discovery.resend();
    discovery.resend();
    wires[0].deliver(&answer, "10.0.0.1:5353");
    assert_eq!(learn(&mut discovery), []);
    let again = [0, 1].map(|at: usize| wires[at].take_sent(kinds[at]));
    assert_eq!((again[0].len(), again[1].len()), (1, 1));
    // The class of the question: unicast wanted at first, and then not.
    let class = first[0].len() - 2;
    assert_eq!((first[0][class], again[0][0][class]), (0x80, 0));
    let id = |message: &[u8]| element(message, "wsa:MessageID");
    assert_ne!(id(&first[1]), id(&again[1][0]));

    // A late answer to the first probe still counts.
    let late = matches("Probe", &id(&first[1]), UUID, COMPUTER, "");
    wires[1].deliver(&late, "10.0.0.2:3702");
    assert_eq!(learn(&mut discovery).len(), 1);
}

#[test]
fn metadata_requests_are_bounded_and_failures_are_counted() {
    let web = Web::default();
    let (mut discovery, wire, probe) = probed(with_web(&web));
    for host in 1..=40 {
        let endpoint = format!("urn:x:{host}");
        let xaddr = format!("http://10.0.0.{host}:5357/x");
        let answer = matches("Probe", &probe, &endpoint, COMPUTER, &xaddr);
        wire.deliver(&answer, &format!("10.0.0.{host}:3702"));
    }
    assert_eq!(learn(&mut discovery).len(), 40);
    assert_eq!(web.asked().len(), 16);
    for host in 1..=40 {
        let answer = match host % 2 {
            0 => Err(FetchRefused::TimedOut),
            _ => Ok(b"<html>".to_vec()),
        };
        web.answer(&format!("10.0.0.{host}:5357"), answer);
    }
    assert_eq!(learn(&mut discovery), []);
    assert_eq!(web.asked().len(), 40);
    assert_eq!(discovery.notes().metadata_refused, 40);
}

#[test]
fn a_run_goes_on_until_its_last_socket_fails() {
    let kinds = [SocketKind::MdnsV4, SocketKind::MdnsV6];
    let (mut discovery, wires) = run(&kinds, options());
    wires[0].0.lock().unwrap().refuse_sends = Some(SocketRefused::NotPermitted);
    // It cannot ask, and still hears an announcement.
    wires[0].deliver(&complete("a", "a", 445, "10.0.0.1"), "10.0.0.1:5353");
    assert_eq!(learn(&mut discovery).len(), 1);
    wires[0].fail(SocketRefused::NetworkDown);
    assert_eq!(learn(&mut discovery), []);
    wires[1].fail(SocketRefused::Closed);
    for _ in 0..2 {
        assert_eq!(poll_next(&mut discovery), Poll::Ready(None));
    }
    let fault = |kind, step, why| SocketFault { kind, step, why };
    assert_eq!(
        discovery.notes().socket_faults,
        [
            fault(kinds[0], SocketStep::Send, SocketRefused::NotPermitted),
            fault(kinds[0], SocketStep::Receive, SocketRefused::NetworkDown),
            fault(kinds[1], SocketStep::Receive, SocketRefused::Closed),
        ]
    );
}

#[test]
fn a_busy_socket_does_not_hold_up_the_others() {
    let kinds = [SocketKind::MdnsV4, SocketKind::MdnsV6];
    let (mut discovery, wires) = run(&kinds, options());
    for number in 0..100 {
        let server = format!("s{number}");
        let answer = complete(&server, &server, 445, &format!("10.0.0.{}", number + 1));
        wires[0].deliver(&answer, "10.0.0.1:5353");
    }
    wires[1].deliver(
        &complete("other", "other", 445, "fd00::1"),
        "[fe80::1%2]:5353",
    );
    let found = learn(&mut discovery);
    let place = found
        .iter()
        .position(|found| name(found) == Some("other"))
        .unwrap();
    assert!(place < 4, "{place}");
}
