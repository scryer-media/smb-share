//! The WS-Discovery messages, and the metadata exchange that follows them.
//!
//! Windows and the servers that imitate it answer the April 2005 version.
//! Questions are asked in that version unless the caller says otherwise;
//! answers are read in that one and in version 1.1.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use super::name::{GroupName, Membership, ServerName};
use super::xml::{Document, Name, XmlRefused, escape};

/// The largest datagram read. It is the largest envelope that the Devices
/// Profile for Web Services lets a device send.
pub const MAX_DATAGRAM: usize = 32_767;
/// The largest metadata document read.
pub const MAX_METADATA: usize = 64 * 1024;
/// The most servers read from one datagram.
pub const MAX_TARGETS: usize = 16;
/// The most addresses kept for one server.
pub const MAX_XADDRS: usize = 16;
/// What the metadata request's `Content-Type` header says.
pub const CONTENT_TYPE: &str = "application/soap+xml";

/// The longest address kept, in bytes.
const MAX_XADDR_BYTES: usize = 512;
const MAX_PATH_BYTES: usize = 256;
const MAX_ENDPOINT_BYTES: usize = 256;
/// Ports below this belong to other well-known services.
const LOWEST_PORT: u16 = 1024;

const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
const MEX: &str = "http://schemas.xmlsoap.org/ws/2004/09/mex";
const PUB: &str = "http://schemas.microsoft.com/windows/pub/2005/07";
const GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
const GET_RESPONSE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse";
const COMPUTER: Name<'static> = (PUB, "Computer");

/// The version of WS-Discovery a message is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WsdVersion {
    /// The one Windows uses.
    #[default]
    April2005,
    /// The OASIS standard.
    V1_1,
}

impl WsdVersion {
    const ALL: [Self; 2] = [Self::April2005, Self::V1_1];

    const fn discovery(self) -> &'static str {
        match self {
            Self::April2005 => "http://schemas.xmlsoap.org/ws/2005/04/discovery",
            Self::V1_1 => "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
        }
    }

    const fn addressing(self) -> &'static str {
        match self {
            Self::April2005 => "http://schemas.xmlsoap.org/ws/2004/08/addressing",
            Self::V1_1 => "http://www.w3.org/2005/08/addressing",
        }
    }

    const fn devices(self) -> &'static str {
        match self {
            Self::April2005 => "http://schemas.xmlsoap.org/ws/2006/02/devprof",
            Self::V1_1 => "http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01",
        }
    }

    /// Where a question to the whole group is addressed.
    const fn everyone(self) -> &'static str {
        match self {
            Self::April2005 => "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
            Self::V1_1 => "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01",
        }
    }

    const fn anonymous(self) -> &'static str {
        match self {
            Self::April2005 => "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous",
            Self::V1_1 => "http://www.w3.org/2005/08/addressing/anonymous",
        }
    }
}

/// The id of a message, by which its answer is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId([u8; 16]);

impl MessageId {
    /// An id from 16 random bytes. Each message needs its own: a server drops
    /// one whose id it has seen.
    pub fn from_random(mut bytes: [u8; 16]) -> Self {
        // The version and variant of a random UUID.
        let [.., version, _, variant, _, _, _, _, _, _, _] = &mut bytes;
        *version = (*version & 0x0f) | 0x40;
        *variant = (*variant & 0x3f) | 0x80;
        Self(bytes)
    }

    fn parse(text: &str) -> Option<Self> {
        let uuid = strip_prefix_any_case(text, "urn:").unwrap_or(text);
        let uuid = strip_prefix_any_case(uuid, "uuid:")?;
        if uuid.len() != 36 {
            return None;
        }
        let mut digits = uuid.char_indices().filter_map(|(at, c)| match at {
            8 | 13 | 18 | 23 => (c != '-').then_some(None),
            _ => Some(c.to_digit(16).and_then(|digit| u8::try_from(digit).ok())),
        });
        let mut bytes = [0; 16];
        for byte in &mut bytes {
            *byte = digits.next()?? << 4 | digits.next()??;
        }
        digits.next().is_none().then_some(Self(bytes))
    }
}

/// As `urn:uuid:` and the UUID.
impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("urn:uuid:")?;
        for (at, byte) in self.0.iter().enumerate() {
            if matches!(at, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The lasting name a server gives itself, most often `urn:uuid:` and a UUID.
/// It is the same whichever of its addresses a server answers from.
///
/// It is 1 to 256 bytes of visible ASCII.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndpointAddress(String);

impl EndpointAddress {
    fn new(text: &str) -> Option<Self> {
        let fits = !text.is_empty()
            && text.len() <= MAX_ENDPOINT_BYTES
            && text.bytes().all(|byte| byte.is_ascii_graphic());
        fits.then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The path of a metadata address: a "/" and up to 255 more bytes of the
/// characters a URL's path and query may hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UrlPath(String);

impl UrlPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why an address a server gave is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum XAddrRefused {
    #[error("the address is longer than 512 bytes")]
    TooLong,
    #[error("the address is not an http one")]
    NotHttp,
    #[error("the address names its host instead of giving its IP address")]
    HostNotAnAddress,
    #[error("the address is that of another machine")]
    OtherHost,
    #[error("the port is not a number from 1024 to 65535")]
    PortRefused,
    #[error("the path is too long or holds a character that is not allowed")]
    PathRefused,
}

/// Checks an address from an answer that came from `source`, and returns what
/// to connect to.
///
/// Only `http://<source's own IP address>:<port><path>` passes, so an answer
/// can never send a request to a machine that did not give it. The scope id of
/// `source` is kept.
pub fn accept_xaddr(
    xaddr: &str,
    source: SocketAddr,
) -> Result<(SocketAddr, UrlPath), XAddrRefused> {
    if xaddr.len() > MAX_XADDR_BYTES {
        return Err(XAddrRefused::TooLong);
    }
    let rest = strip_prefix_any_case(xaddr, "http://").ok_or(XAddrRefused::NotHttp)?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(at) => rest.split_at_checked(at).unwrap_or((rest, "")),
        None => (rest, ""),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, port) = v6.split_once(']').ok_or(XAddrRefused::HostNotAnAddress)?;
        let host = host.parse().map(IpAddr::V6);
        (host, port)
    } else {
        let at = authority.find(':').unwrap_or(authority.len());
        let (host, port) = authority.split_at_checked(at).unwrap_or((authority, ""));
        (host.parse().map(IpAddr::V4), port)
    };
    let host = host.map_err(|_| XAddrRefused::HostNotAnAddress)?;
    if host != source.ip() {
        return Err(XAddrRefused::OtherHost);
    }
    // No port means port 80, which is refused like every port below 1024.
    let port = port
        .strip_prefix(':')
        .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u16>().ok())
        .filter(|port| *port >= LOWEST_PORT)
        .ok_or(XAddrRefused::PortRefused)?;
    let path = if path.is_empty() { "/" } else { path };
    let allowed = path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@%?".contains(&byte));
    if !allowed {
        return Err(XAddrRefused::PathRefused);
    }
    let mut address = source;
    address.set_port(port);
    Ok((address, UrlPath(path.to_owned())))
}

/// Why a message was not read. Nothing of it is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum WsdRefused {
    #[error("the message is too large")]
    TooLarge,
    #[error("the message cannot be read: {0}")]
    Xml(XmlRefused),
    #[error("the message is not a SOAP envelope with a header and a body")]
    NotSoap,
    /// A question, a goodbye, or something else that names no server.
    #[error("the message does not name a server")]
    OtherAction,
    /// The body does not hold what the header announced.
    #[error("the message lacks a part it has to have")]
    Incomplete,
}

/// A message that says a server is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsdMessage {
    /// The answer to a probe. `relates_to` is the probe's id.
    ProbeMatches {
        relates_to: Option<MessageId>,
        targets: Vec<WsdTarget>,
    },
    /// The answer to a resolve. `relates_to` is the resolve's id.
    ResolveMatches {
        relates_to: Option<MessageId>,
        targets: Vec<WsdTarget>,
    },
    /// Sent without being asked, when a server joins the network.
    Hello { target: WsdTarget },
}

/// One server, as it describes itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsdTarget {
    pub endpoint: EndpointAddress,
    pub kind: WsdKind,
    /// Where it says its metadata is, up to 16 addresses of up to 512 bytes.
    /// These are as the server wrote them: use one only after
    /// [`accept_xaddr`].
    pub xaddrs: Vec<String>,
    pub version: WsdVersion,
}

/// What a server's types say about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsdKind {
    /// A computer that shares files the way Windows does.
    Computer,
    /// Something else, such as a printer or a camera.
    Other,
    /// It gave no types.
    Unstated,
}

/// The question that asks every device to answer.
///
/// It asks for devices and not for computers, because servers exist that
/// answer nothing narrower. The answers say which ones are computers.
pub fn build_probe(id: MessageId, version: WsdVersion) -> Vec<u8> {
    // Servers exist that compare the type as text, so the prefix has to be
    // "wsdp" too.
    let action = format!("{}/Probe", version.discovery());
    let body = "<wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe>";
    envelope(version, version.everyone(), &action, id, "", body)
}

/// The question that asks one server for its addresses. It goes to the group,
/// and only the server that has this endpoint answers.
pub fn build_resolve(id: MessageId, endpoint: &EndpointAddress, version: WsdVersion) -> Vec<u8> {
    let action = format!("{}/Resolve", version.discovery());
    let body = format!(
        "<wsd:Resolve><wsa:EndpointReference><wsa:Address>{}</wsa:Address>\
         </wsa:EndpointReference></wsd:Resolve>",
        escape(endpoint.as_str())
    );
    envelope(version, version.everyone(), &action, id, "", &body)
}

/// The body of the POST that asks a server for its metadata. `client` stands
/// for the asker, and may be the same in every request of one run.
pub fn build_get(
    id: MessageId,
    client: MessageId,
    endpoint: &EndpointAddress,
    version: WsdVersion,
) -> Vec<u8> {
    let headers = format!(
        "<wsa:ReplyTo><wsa:Address>{}</wsa:Address></wsa:ReplyTo>\
         <wsa:From><wsa:Address>{client}</wsa:Address></wsa:From>",
        version.anonymous()
    );
    envelope(version, endpoint.as_str(), GET, id, &headers, "")
}

fn envelope(
    version: WsdVersion,
    to: &str,
    action: &str,
    id: MessageId,
    headers: &str,
    body: &str,
) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <soap:Envelope xmlns:soap=\"{SOAP}\" xmlns:wsa=\"{}\" xmlns:wsd=\"{}\" xmlns:wsdp=\"{}\">\
         <soap:Header><wsa:To>{}</wsa:To><wsa:Action>{action}</wsa:Action>\
         <wsa:MessageID>{id}</wsa:MessageID>{headers}</soap:Header>\
         <soap:Body>{body}</soap:Body></soap:Envelope>",
        version.addressing(),
        version.discovery(),
        version.devices(),
        escape(to),
    )
    .into_bytes()
}

/// A SOAP message opened up as far as its header and body.
struct Envelope<'a> {
    document: Document<'a>,
    header: usize,
    body: usize,
}

impl<'a> Envelope<'a> {
    fn open(message: &'a [u8], limit: usize) -> Result<Self, WsdRefused> {
        if message.len() > limit {
            return Err(WsdRefused::TooLarge);
        }
        let document = Document::parse(message).map_err(WsdRefused::Xml)?;
        let root = document
            .root((SOAP, "Envelope"))
            .ok_or(WsdRefused::NotSoap)?;
        let header = document.child(root, (SOAP, "Header"));
        let body = document.child(root, (SOAP, "Body"));
        match (header, body) {
            (Some(header), Some(body)) => Ok(Self {
                document,
                header,
                body,
            }),
            _ => Err(WsdRefused::NotSoap),
        }
    }

    fn header(&self, version: WsdVersion, name: &str) -> Option<&str> {
        self.document
            .child_text(self.header, (version.addressing(), name))
    }
}

/// Which message an action announces.
#[derive(Clone, Copy)]
enum Action {
    ProbeMatches,
    ResolveMatches,
    Hello,
}

impl Action {
    fn read(uri: &str, version: WsdVersion) -> Option<Self> {
        match uri.strip_prefix(version.discovery())? {
            "/ProbeMatches" => Some(Self::ProbeMatches),
            "/ResolveMatches" => Some(Self::ResolveMatches),
            "/Hello" => Some(Self::Hello),
            _ => None,
        }
    }
}

/// Reads a datagram, in either version.
///
/// A target without a usable endpoint is left out, and so is each one past
/// the sixteenth.
pub fn parse_message(datagram: &[u8]) -> Result<WsdMessage, WsdRefused> {
    let envelope = Envelope::open(datagram, MAX_DATAGRAM)?;
    let (version, action) = WsdVersion::ALL
        .into_iter()
        .find_map(|version| {
            let uri = envelope.header(version, "Action")?;
            Some((version, Action::read(uri, version)?))
        })
        .ok_or(WsdRefused::OtherAction)?;
    let relates_to = envelope
        .header(version, "RelatesTo")
        .and_then(MessageId::parse);
    let document = &envelope.document;
    let targets = |list: &str, item: &str| {
        let list = document
            .child(envelope.body, (version.discovery(), list))
            .ok_or(WsdRefused::Incomplete)?;
        Ok(document
            .children(list, (version.discovery(), item))
            .take(MAX_TARGETS)
            .filter_map(|item| read_target(document, item, version))
            .collect())
    };
    match action {
        Action::ProbeMatches => Ok(WsdMessage::ProbeMatches {
            relates_to,
            targets: targets("ProbeMatches", "ProbeMatch")?,
        }),
        Action::ResolveMatches => Ok(WsdMessage::ResolveMatches {
            relates_to,
            targets: targets("ResolveMatches", "ResolveMatch")?,
        }),
        Action::Hello => document
            .child(envelope.body, (version.discovery(), "Hello"))
            .and_then(|hello| read_target(document, hello, version))
            .map(|target| WsdMessage::Hello { target })
            .ok_or(WsdRefused::Incomplete),
    }
}

fn read_target(document: &Document<'_>, item: usize, version: WsdVersion) -> Option<WsdTarget> {
    let reference = document.child(item, (version.addressing(), "EndpointReference"))?;
    let endpoint = document.child_text(reference, (version.addressing(), "Address"))?;
    let xaddrs = document
        .child_text(item, (version.discovery(), "XAddrs"))
        .unwrap_or_default();
    Some(WsdTarget {
        endpoint: EndpointAddress::new(endpoint)?,
        kind: read_kind(document, item, (version.discovery(), "Types")),
        xaddrs: xaddrs
            .split_ascii_whitespace()
            .filter(|xaddr| xaddr.len() <= MAX_XADDR_BYTES)
            .take(MAX_XADDRS)
            .map(str::to_owned)
            .collect(),
        version,
    })
}

fn read_kind(document: &Document<'_>, parent: usize, types: Name<'_>) -> WsdKind {
    let Some(types) = document.child(parent, types) else {
        return WsdKind::Unstated;
    };
    let mut written = document.text(types).split_ascii_whitespace().peekable();
    if written.peek().is_none() {
        WsdKind::Unstated
    } else if written.any(|written| document.means(types, written, COMPUTER)) {
        WsdKind::Computer
    } else {
        WsdKind::Other
    }
}

/// What a server's metadata says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsdMetadata {
    /// Whether it is a computer that shares files the way Windows does.
    pub is_computer: bool,
    /// The computer's name, when it gave a usable one.
    pub computer: Option<ServerName>,
    /// What the computer belongs to, when it says so in a form that is known.
    pub membership: Option<Membership>,
    /// The name for people that some servers give instead.
    pub friendly_name: Option<ServerName>,
}

/// Reads the answer to [`build_get`], in either version.
pub fn parse_metadata(body: &[u8]) -> Result<WsdMetadata, WsdRefused> {
    let envelope = Envelope::open(body, MAX_METADATA)?;
    let document = &envelope.document;
    let answered = WsdVersion::ALL
        .into_iter()
        .any(|version| envelope.header(version, "Action") == Some(GET_RESPONSE));
    if !answered {
        return Err(WsdRefused::OtherAction);
    }
    let metadata = document
        .child(envelope.body, (MEX, "Metadata"))
        .ok_or(WsdRefused::Incomplete)?;
    let mut read = WsdMetadata {
        is_computer: false,
        computer: None,
        membership: None,
        friendly_name: None,
    };
    // The document says what each section is by its content, so the section's
    // own `Dialect` adds nothing.
    for section in document.children(metadata, (MEX, "MetadataSection")) {
        for version in WsdVersion::ALL {
            let devices = version.devices();
            if let Some(device) = document.child(section, (devices, "ThisDevice"))
                && let Some(name) = document.child_text(device, (devices, "FriendlyName"))
                && let Ok(name) = ServerName::new(name)
            {
                read.friendly_name.get_or_insert(name);
            }
            for relationship in document.children(section, (devices, "Relationship")) {
                let is_host = document
                    .attribute(relationship, "Type")
                    .and_then(|kind| kind.strip_prefix(devices))
                    == Some("/host");
                if !is_host || read.is_computer {
                    continue;
                }
                let Some(host) = document.child(relationship, (devices, "Host")) else {
                    continue;
                };
                let kind = read_kind(document, host, (devices, "Types"));
                if kind != WsdKind::Computer {
                    continue;
                }
                read.is_computer = true;
                if let Some(computer) = document.child_text(host, COMPUTER) {
                    let (name, membership) = read_computer(computer);
                    read.computer = name;
                    read.membership = membership;
                }
            }
        }
    }
    Ok(read)
}

/// Reads `NAME/Workgroup:GROUP`, `NAME\Domain:DOMAIN` or `NAME\NotJoined`.
/// Servers do not agree on which slash goes with which.
fn read_computer(text: &str) -> (Option<ServerName>, Option<Membership>) {
    let Some((name, rest)) = text.split_once(['/', '\\']) else {
        return (ServerName::new(text).ok(), None);
    };
    let membership = rest.split_once(':').and_then(|(kind, group)| {
        let group = GroupName::new(group).ok()?;
        if kind.eq_ignore_ascii_case("Workgroup") {
            Some(Membership::Workgroup(group))
        } else if kind.eq_ignore_ascii_case("Domain") {
            Some(Membership::Domain(group))
        } else {
            None
        }
    });
    (ServerName::new(name).ok(), membership)
}

fn strip_prefix_any_case<'t>(text: &'t str, prefix: &str) -> Option<&'t str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "4c4c4544-0051-4e10-8057-b7c04f4e3232";

    fn id(byte: u8) -> MessageId {
        MessageId::from_random([byte; 16])
    }

    fn endpoint() -> EndpointAddress {
        EndpointAddress::new(&format!("urn:uuid:{UUID}")).unwrap()
    }

    /// The shape Windows answers with: every namespace declared on the root,
    /// types with their own prefixes, and several addresses.
    fn windows_probe_match() -> String {
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
 xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07"><soap:Header>
<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
<wsa:MessageID>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:MessageID>
<wsa:RelatesTo>{}</wsa:RelatesTo>
<wsd:AppSequence InstanceId="1" MessageNumber="2"></wsd:AppSequence></soap:Header>
<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference>
<wsa:Address>urn:uuid:{UUID}</wsa:Address></wsa:EndpointReference>
<wsd:Types>wsdp:Device pub:Computer</wsd:Types>
<wsd:XAddrs>http://192.168.1.5:5357/{UUID}/ http://[fe80::5]:5357/{UUID}/</wsd:XAddrs>
<wsd:MetadataVersion>2</wsd:MetadataVersion></wsd:ProbeMatch></wsd:ProbeMatches>
</soap:Body></soap:Envelope>"#,
            id(7)
        )
    }

    fn metadata(computer: &str, host_types: &str) -> String {
        format!(
            r#"<s:Envelope xmlns:s="{SOAP}" xmlns:a="{}" xmlns:x="{MEX}" xmlns:d="{}" xmlns:p="{PUB}">
<s:Header><a:Action>{GET_RESPONSE}</a:Action></s:Header><s:Body><x:Metadata>
<x:MetadataSection Dialect="d"><d:ThisDevice><d:FriendlyName>Device nas</d:FriendlyName>
</d:ThisDevice></x:MetadataSection><x:MetadataSection Dialect="r">
<d:Relationship Type="{}/host"><d:Host><d:Types>{host_types}</d:Types>
<p:Computer>{computer}</p:Computer></d:Host></d:Relationship>
</x:MetadataSection></x:Metadata></s:Body></s:Envelope>"#,
            WsdVersion::April2005.addressing(),
            WsdVersion::April2005.devices(),
            WsdVersion::April2005.devices(),
        )
    }

    #[test]
    fn a_message_id_is_a_random_uuid_and_reads_back() {
        let id = MessageId::from_random([0xff; 16]);
        let text = id.to_string();
        assert_eq!(text, "urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(MessageId::parse(&text), Some(id));
        assert_eq!(MessageId::parse(&text.to_ascii_uppercase()), Some(id));
        assert_eq!(MessageId::parse(&text[4..]), Some(id));
        for bad in [
            "",
            "urn:uuid:",
            &text[9..],
            &text[..text.len() - 1],
            "urn:uuid:ffffffff-ffff-4fff-bfff-fffffffffff-",
            "urn:uuid:fffffffffffff-4fff-bfff-ffffffffffff",
            "urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffff\u{e9}",
        ] {
            assert_eq!(MessageId::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_probe_asks_every_device() {
        for version in WsdVersion::ALL {
            let probe = build_probe(id(1), version);
            let read = Envelope::open(&probe, MAX_DATAGRAM).unwrap();
            assert_eq!(read.header(version, "To"), Some(version.everyone()));
            assert_eq!(
                read.header(version, "MessageID"),
                Some(id(1).to_string().as_str())
            );
            let wsd = version.discovery();
            let action = format!("{wsd}/Probe");
            assert_eq!(read.header(version, "Action"), Some(action.as_str()));
            let body = read.document.child(read.body, (wsd, "Probe")).unwrap();
            let types = read.document.child(body, (wsd, "Types")).unwrap();
            assert_eq!(read.document.text(types), "wsdp:Device");
            let device = (version.devices(), "Device");
            assert!(read.document.means(types, "wsdp:Device", device));
            // A question is never taken for an answer.
            assert_eq!(parse_message(&probe), Err(WsdRefused::OtherAction));
        }
    }

    #[test]
    fn what_a_server_calls_itself_is_escaped() {
        let version = WsdVersion::April2005;
        let hostile = EndpointAddress::new("urn:x</wsa:Address><evil/>&amp;").unwrap();
        let resolve = build_resolve(id(1), &hostile, version);
        let read = Envelope::open(&resolve, MAX_DATAGRAM).unwrap();
        let body = read
            .document
            .child(read.body, (version.discovery(), "Resolve"))
            .unwrap();
        let reference = (version.addressing(), "EndpointReference");
        let reference = read.document.child(body, reference).unwrap();
        assert_eq!(
            read.document
                .child_text(reference, (version.addressing(), "Address")),
            Some(hostile.as_str())
        );
        let get = build_get(id(1), id(2), &hostile, version);
        let read = Envelope::open(&get, MAX_METADATA).unwrap();
        assert_eq!(read.header(version, "To"), Some(hostile.as_str()));
        assert_eq!(read.header(version, "Action"), Some(GET));
    }

    #[test]
    fn a_windows_answer_is_read() {
        let WsdMessage::ProbeMatches {
            relates_to,
            targets,
        } = parse_message(windows_probe_match().as_bytes()).unwrap()
        else {
            panic!("not probe matches");
        };
        assert_eq!(relates_to, Some(id(7)));
        assert_eq!(
            targets,
            [WsdTarget {
                endpoint: endpoint(),
                kind: WsdKind::Computer,
                xaddrs: vec![
                    format!("http://192.168.1.5:5357/{UUID}/"),
                    format!("http://[fe80::5]:5357/{UUID}/"),
                ],
                version: WsdVersion::April2005,
            }]
        );
    }

    #[test]
    fn version_1_1_and_other_prefixes_are_read() {
        let text = windows_probe_match()
            .replace(
                WsdVersion::April2005.addressing(),
                WsdVersion::V1_1.addressing(),
            )
            .replace(
                WsdVersion::April2005.discovery(),
                WsdVersion::V1_1.discovery(),
            )
            .replace(WsdVersion::April2005.devices(), WsdVersion::V1_1.devices())
            .replace("pub:", "q:")
            .replace("xmlns:pub", "xmlns:q");
        let WsdMessage::ProbeMatches { targets, .. } = parse_message(text.as_bytes()).unwrap()
        else {
            panic!("not probe matches");
        };
        assert_eq!(targets[0].version, WsdVersion::V1_1);
        assert_eq!(targets[0].kind, WsdKind::Computer);
    }

    #[test]
    fn types_are_read_by_namespace() {
        let kind = |text: String| match parse_message(text.as_bytes()).unwrap() {
            WsdMessage::ProbeMatches { targets, .. } => targets[0].kind,
            other => panic!("{other:?}"),
        };
        let types = "wsdp:Device pub:Computer";
        let with = |types_now| kind(windows_probe_match().replace(types, types_now));
        assert_eq!(with("wsdp:Device"), WsdKind::Other);
        assert_eq!(with("wsdp:Computer"), WsdKind::Other);
        assert_eq!(with(" "), WsdKind::Unstated);
        assert_eq!(
            kind(windows_probe_match().replace(&format!("<wsd:Types>{types}</wsd:Types>"), "")),
            WsdKind::Unstated
        );
    }

    #[test]
    fn every_prefix_of_an_answer_is_refused_and_every_changed_byte_is_survived() {
        let answers = [
            (windows_probe_match(), true),
            (metadata("NAS/Workgroup:HOME", "p:Computer"), false),
        ];
        for (text, is_datagram) in answers {
            let read = |bytes: &[u8]| {
                if is_datagram {
                    parse_message(bytes).is_ok()
                } else {
                    parse_metadata(bytes).is_ok()
                }
            };
            assert!(read(text.as_bytes()));
            for length in 0..text.len() {
                assert!(!read(&text.as_bytes()[..length]), "{length} bytes");
            }
            for at in 0..text.len() {
                for byte in [b'<', b'&', b'"', b':', 0xff] {
                    let mut changed = text.clone().into_bytes();
                    changed[at] = byte;
                    let _ = read(&changed);
                }
            }
        }
    }

    #[test]
    fn one_answer_names_at_most_sixteen_servers_and_addresses() {
        let text = windows_probe_match();
        let (start, end) = (
            text.find("<wsd:ProbeMatch>").unwrap(),
            text.find("</wsd:ProbeMatches>").unwrap(),
        );
        let many = text[start..end].repeat(30);
        let text = format!("{}{many}{}", &text[..start], &text[end..]);
        let text = text.replacen(
            "<wsd:XAddrs>",
            &format!("<wsd:XAddrs>{}", "x ".repeat(99)),
            1,
        );
        let WsdMessage::ProbeMatches { targets, .. } = parse_message(text.as_bytes()).unwrap()
        else {
            panic!("not probe matches");
        };
        assert_eq!(targets.len(), MAX_TARGETS);
        assert_eq!(targets[0].xaddrs.len(), MAX_XADDRS);
    }

    #[test]
    fn what_is_not_an_answer_is_refused() {
        assert_eq!(
            parse_message(&vec![b' '; MAX_DATAGRAM + 1]),
            Err(WsdRefused::TooLarge)
        );
        assert_eq!(parse_message(b"<a/>"), Err(WsdRefused::NotSoap));
        assert_eq!(
            parse_message(b"<!DOCTYPE a><a/>"),
            Err(WsdRefused::Xml(XmlRefused::DocumentType))
        );
        for (from, to, why) in [
            ("/ProbeMatches<", "/Bye<", WsdRefused::OtherAction),
            // The body has to hold what the action says.
            ("/ProbeMatches<", "/Hello<", WsdRefused::Incomplete),
            ("/ProbeMatches<", "/ResolveMatches<", WsdRefused::Incomplete),
        ] {
            let text = windows_probe_match().replacen(from, to, 1);
            assert_eq!(parse_message(text.as_bytes()), Err(why), "{to}");
        }
    }

    #[test]
    fn a_target_without_a_usable_endpoint_is_left_out() {
        let endpoint = format!("<wsa:Address>urn:uuid:{UUID}</wsa:Address>");
        let long = "x".repeat(257);
        for bad in ["", "two words", "\u{e9}", &long] {
            let bad = format!("<wsa:Address>{bad}</wsa:Address>");
            let text = windows_probe_match().replace(&endpoint, &bad);
            assert!(matches!(
                parse_message(text.as_bytes()),
                Ok(WsdMessage::ProbeMatches { targets, .. }) if targets.is_empty()
            ));
        }
    }

    #[test]
    fn only_the_sender_s_own_address_is_accepted() {
        let v4: SocketAddr = "192.168.1.5:3702".parse().unwrap();
        let v6: SocketAddr = "[fe80::5%4]:3702".parse().unwrap();
        let accepted = |xaddr, source| {
            let (address, path) = accept_xaddr(xaddr, source).unwrap();
            (address.to_string(), path.as_str().to_owned())
        };
        assert_eq!(
            accepted("http://192.168.1.5:5357/abc/", v4),
            ("192.168.1.5:5357".to_owned(), "/abc/".to_owned())
        );
        assert_eq!(
            accepted("HTTP://192.168.1.5:5357", v4),
            ("192.168.1.5:5357".to_owned(), "/".to_owned())
        );
        assert_eq!(
            accepted("http://[fe80::5]:5357/a?b", v6),
            ("[fe80::5%4]:5357".to_owned(), "/a?b".to_owned())
        );
        let huge = format!("http://192.168.1.5:5357/{}", "a".repeat(10_000));
        let long_path = format!("http://192.168.1.5:5357/{}", "a".repeat(256));
        for (xaddr, why) in [
            ("", XAddrRefused::NotHttp),
            ("https://192.168.1.5:5358/", XAddrRefused::NotHttp),
            ("file:///etc/passwd", XAddrRefused::NotHttp),
            ("http://nas:5357/", XAddrRefused::HostNotAnAddress),
            ("http://nas.example.com/", XAddrRefused::HostNotAnAddress),
            ("http://3232235781:5357/", XAddrRefused::HostNotAnAddress),
            ("http://[192.168.1.5]:5357/", XAddrRefused::HostNotAnAddress),
            (
                "http://192.168.1.5@10.0.0.1:5357/",
                XAddrRefused::HostNotAnAddress,
            ),
            ("http://[fe80::5:5357/", XAddrRefused::HostNotAnAddress),
            ("http://192.168.1.6:5357/", XAddrRefused::OtherHost),
            ("http://127.0.0.1:5357/", XAddrRefused::OtherHost),
            ("http://[fe80::5]:5357/", XAddrRefused::OtherHost),
            ("http://192.168.1.5/", XAddrRefused::PortRefused),
            ("http://192.168.1.5:80/", XAddrRefused::PortRefused),
            ("http://192.168.1.5:65536/", XAddrRefused::PortRefused),
            ("http://192.168.1.5:+5357/", XAddrRefused::PortRefused),
            ("http://192.168.1.5:5357@x/", XAddrRefused::PortRefused),
            (
                "http://192.168.1.5:5357/a\r\nX: y",
                XAddrRefused::PathRefused,
            ),
            ("http://192.168.1.5:5357/a#b", XAddrRefused::PathRefused),
            ("http://192.168.1.5:5357?a", XAddrRefused::PathRefused),
            (&long_path, XAddrRefused::PathRefused),
            (&huge, XAddrRefused::TooLong),
        ] {
            assert_eq!(accept_xaddr(xaddr, v4), Err(why), "{xaddr}");
        }
    }

    #[test]
    fn metadata_names_the_computer_and_its_group() {
        let group = |name| GroupName::new(name).unwrap();
        for (text, name, membership) in [
            (
                "NAS/Workgroup:HOME",
                Some("NAS"),
                Some(Membership::Workgroup(group("HOME"))),
            ),
            (
                "pc\\Domain:corp",
                Some("pc"),
                Some(Membership::Domain(group("corp"))),
            ),
            (
                "pc/domain:corp",
                Some("pc"),
                Some(Membership::Domain(group("corp"))),
            ),
            ("PC\\NotJoined", Some("PC"), None),
            ("PC", Some("PC"), None),
            ("PC/Workgroup:", Some("PC"), None),
            ("", None, None),
            (
                "&#9;/Workgroup:HOME",
                None,
                Some(Membership::Workgroup(group("HOME"))),
            ),
            ("a&#x202e;b/Else:HOME", None, None),
        ] {
            let read = parse_metadata(metadata(text, "p:Computer").as_bytes()).unwrap();
            assert!(read.is_computer);
            assert_eq!(read.computer.as_ref().map(ServerName::as_str), name);
            assert_eq!(read.membership, membership, "{text}");
            assert_eq!(read.friendly_name.unwrap().as_str(), "Device nas");
        }
    }

    #[test]
    fn metadata_of_something_else_is_no_computer() {
        let read = parse_metadata(metadata("NAS/Workgroup:HOME", "d:Printer").as_bytes()).unwrap();
        assert!(!read.is_computer);
        assert_eq!(read.computer, None);
        let text = metadata("NAS", "p:Computer").replace(GET_RESPONSE, GET);
        assert_eq!(
            parse_metadata(text.as_bytes()),
            Err(WsdRefused::OtherAction)
        );
        assert_eq!(
            parse_metadata(&vec![b' '; MAX_METADATA + 1]),
            Err(WsdRefused::TooLarge)
        );
    }
}
