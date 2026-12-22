//! The mDNS and DNS-SD messages that find `_smb._tcp` services.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::servers::is_dialable;

/// The largest datagram read. RFC 6762 section 17 allows no larger packet.
pub const MAX_DATAGRAM: usize = 9000;
/// The most records one datagram may say it holds.
pub const MAX_RECORDS: usize = 256;
/// The most questions one follow-up query asks.
pub const MAX_QUESTIONS: usize = 8;

/// The most strings kept from one TXT record.
const MAX_STRINGS: usize = 32;
/// Queries stay under the smallest common MTU.
const MAX_QUERY_BYTES: usize = 1200;
/// The longest name on the wire (RFC 1035 section 2.3.4).
const MAX_NAME_BYTES: usize = 255;
/// The most compression pointers followed in one name.
const MAX_POINTERS: usize = 32;
const HEADER_BYTES: usize = 12;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
/// "Answer by unicast" in a question (RFC 6762 section 5.4), "flush the cache"
/// in a record (section 10.2). Never part of the class.
const TOP_BIT: u16 = 0x8000;

/// `_smb._tcp.local`, as it is on the wire.
const SERVICE: &[u8] = b"\x04_smb\x04_tcp\x05local\x00";
const LOCAL: &[u8] = b"\x05local\x00";

/// How a query asks to be answered. It makes no difference on a socket that
/// is not bound to port 5353: that one is always answered by unicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MdnsReply {
    /// To the group. Right whenever other programs on this machine may also
    /// use port 5353, since a unicast answer then reaches only one of them
    /// (RFC 6762 section 15.1).
    #[default]
    Multicast,
    /// Straight to the asker, which keeps the answers off the rest of the
    /// network. For the first query after joining a network, on a socket that
    /// has port 5353 to itself (RFC 6762 section 5.4).
    Unicast,
}

/// Why a datagram was not read. Nothing of it is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum MdnsRefused {
    #[error("the datagram is larger than 9000 bytes")]
    TooLarge,
    #[error("the datagram ends early")]
    Truncated,
    /// Somebody's question. It is never answered.
    #[error("the message is a query")]
    Query,
    #[error("the message is not a successful standard answer")]
    NotAnAnswer,
    #[error("the message holds more than 256 records")]
    TooManyRecords,
    #[error("a name is longer than 255 bytes")]
    NameTooLong,
    #[error("a name is not encoded as DNS names are")]
    NameMalformed,
    /// A compression pointer that does not lead backwards, or one of too many.
    #[error("a compressed name points where it may not")]
    PointerRefused,
    #[error("a record's length does not fit its content")]
    RecordMalformed,
}

/// A name in the DNS: at most 255 bytes, each label at most 63.
///
/// Two names are equal when they differ only in the case of ASCII letters
/// (RFC 6762 section 16).
#[derive(Clone)]
pub struct DnsName {
    /// Labels, each after its length, then a zero. A length is at most 63, so
    /// it is never mistaken for a letter.
    wire: Vec<u8>,
}

impl DnsName {
    fn is_under(&self, parent: &[u8]) -> bool {
        // Label by label, so that a label's text never passes for a length.
        let mut rest = self.wire.as_slice();
        while let Some((&length, tail)) = rest.split_first() {
            if rest.eq_ignore_ascii_case(parent) {
                return true;
            }
            rest = tail.get(usize::from(length)..).unwrap_or_default();
        }
        false
    }

    /// Whether this is one label in front of the service's name.
    fn is_instance(&self) -> bool {
        let label = self.first_label();
        !label.is_empty()
            && self
                .wire
                .get(label.len() + 1..)
                .is_some_and(|rest| rest.eq_ignore_ascii_case(SERVICE))
    }

    /// The first label's bytes: in an instance's name, the name for people.
    pub fn first_label(&self) -> &[u8] {
        self.wire
            .split_first()
            .and_then(|(&length, rest)| rest.get(..usize::from(length)))
            .unwrap_or_default()
    }

    /// Equal for equal names.
    pub(super) fn key(&self) -> Vec<u8> {
        self.wire.to_ascii_lowercase()
    }
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        self.wire.eq_ignore_ascii_case(&other.wire)
    }
}

impl Eq for DnsName {}

impl fmt::Debug for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsName({})", self.wire.escape_ascii())
    }
}

/// One record that says something about an SMB server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsRecord {
    /// PTR: a server is there under this name.
    Instance { instance: DnsName },
    /// SRV: the host and the port it is on. The port is never 0.
    Service {
        instance: DnsName,
        host: DnsName,
        port: u16,
    },
    /// TXT: up to 32 strings of up to 255 bytes. Discovery does not use them.
    Text {
        instance: DnsName,
        strings: Vec<Vec<u8>>,
    },
    /// A or AAAA: an address a connection could be made to. The host need not
    /// be an SMB server.
    Address { host: DnsName, address: IpAddr },
}

/// What a follow-up query asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsQuestion {
    /// The host and port of an instance.
    Service { instance: DnsName },
    /// The IPv4 and IPv6 addresses of a host.
    Addresses { host: DnsName },
}

/// The query that asks every SMB server to name itself.
pub fn browse_query(reply: MdnsReply) -> Vec<u8> {
    let class = match reply {
        MdnsReply::Multicast => CLASS_IN,
        MdnsReply::Unicast => CLASS_IN | TOP_BIT,
    };
    let mut query = QueryBuilder::new();
    query.push(&[(SERVICE, TYPE_PTR)], class);
    query.finish()
}

/// A query for what an answer left out. Questions past the eighth, and those
/// that do not fit in 1200 bytes, are not asked.
pub fn follow_up_query(questions: &[MdnsQuestion]) -> Vec<u8> {
    let mut query = QueryBuilder::new();
    for question in questions.iter().take(MAX_QUESTIONS) {
        match question {
            MdnsQuestion::Service { instance } => {
                query.push(&[(&instance.wire, TYPE_SRV)], CLASS_IN);
            }
            MdnsQuestion::Addresses { host } => {
                query.push(&[(&host.wire, TYPE_A), (&host.wire, TYPE_AAAA)], CLASS_IN);
            }
        }
    }
    query.finish()
}

struct QueryBuilder {
    count: u16,
    questions: Vec<u8>,
}

impl QueryBuilder {
    fn new() -> Self {
        Self {
            count: 0,
            questions: Vec::new(),
        }
    }

    /// Adds all of these or, when they do not fit, none.
    fn push(&mut self, questions: &[(&[u8], u16)], class: u16) {
        let more: usize = questions.iter().map(|(name, _)| name.len() + 4).sum();
        if HEADER_BYTES + self.questions.len() + more > MAX_QUERY_BYTES {
            return;
        }
        for (name, kind) in questions {
            self.questions.extend_from_slice(name);
            self.questions.extend_from_slice(&kind.to_be_bytes());
            self.questions.extend_from_slice(&class.to_be_bytes());
            self.count += 1;
        }
    }

    fn finish(self) -> Vec<u8> {
        // The id is zero (RFC 6762 section 18.1) and so is every flag.
        let mut message = vec![0; HEADER_BYTES];
        if let Some(count) = message.get_mut(4..6) {
            count.copy_from_slice(&self.count.to_be_bytes());
        }
        message.extend_from_slice(&self.questions);
        message
    }
}

/// Reads an answer or an announcement, keeping only the records an SMB server
/// is found by, in their order.
///
/// Left out are records of other services and other kinds, records being
/// withdrawn (a TTL of zero, RFC 6762 section 10.1), hosts outside `local`,
/// and addresses nobody can connect to. As section 18.1 asks, neither the id
/// nor any question is looked at.
pub fn parse_response(datagram: &[u8]) -> Result<Vec<MdnsRecord>, MdnsRefused> {
    if datagram.len() > MAX_DATAGRAM {
        return Err(MdnsRefused::TooLarge);
    }
    let mut reader = Reader {
        data: datagram,
        at: 0,
        end: datagram.len(),
    };
    let _id = reader.u16()?;
    let flags = reader.u16()?;
    if flags & 0x8000 == 0 {
        return Err(MdnsRefused::Query);
    }
    // A non-zero opcode or response code (RFC 6762 sections 18.3 and 18.11).
    if flags & 0x780f != 0 {
        return Err(MdnsRefused::NotAnAnswer);
    }
    let questions = usize::from(reader.u16()?);
    let answers = usize::from(reader.u16()?);
    let authorities = usize::from(reader.u16()?);
    let additionals = usize::from(reader.u16()?);
    if questions + answers + authorities + additionals > MAX_RECORDS {
        return Err(MdnsRefused::TooManyRecords);
    }
    // A legacy answer repeats the question (RFC 6762 section 6.7).
    for _ in 0..questions {
        reader.name()?;
        reader.u16()?;
        reader.u16()?;
    }
    let mut records = Vec::new();
    for index in 0..answers + authorities + additionals {
        let record = reader.record()?;
        let is_authority = (answers..answers + authorities).contains(&index);
        if let Some(record) = record
            && !is_authority
        {
            records.push(record);
        }
    }
    Ok(records)
}

/// Reads forward from `at`, never past `end`. Only a compression pointer looks
/// at the rest of the message.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], MdnsRefused> {
        let to = self.at + count;
        if to > self.end {
            return Err(MdnsRefused::Truncated);
        }
        let bytes = self.data.get(self.at..to).ok_or(MdnsRefused::Truncated)?;
        self.at = to;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], MdnsRefused> {
        self.take(N)?.try_into().map_err(|_| MdnsRefused::Truncated)
    }

    fn u8(&mut self) -> Result<u8, MdnsRefused> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Result<u16, MdnsRefused> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, MdnsRefused> {
        self.array().map(u32::from_be_bytes)
    }

    /// A name, with its pointers followed. A pointer has to lead to before the
    /// labels it ends, so the way through the message only goes backwards and
    /// ends.
    fn name(&mut self) -> Result<DnsName, MdnsRefused> {
        let mut wire = Vec::new();
        let mut segment = self.at;
        let mut pointers = 0;
        // Set once a pointer is followed: the reader itself stays behind it.
        let mut elsewhere: Option<Reader<'a>> = None;
        loop {
            let reader = elsewhere.as_mut().unwrap_or(self);
            let length = reader.u8()?;
            match length {
                0 => {
                    wire.push(0);
                    return Ok(DnsName { wire });
                }
                1..=63 => {
                    let label = reader.take(usize::from(length))?;
                    // One byte more for the zero at the end.
                    if wire.len() + label.len() + 2 > MAX_NAME_BYTES {
                        return Err(MdnsRefused::NameTooLong);
                    }
                    wire.push(length);
                    wire.extend_from_slice(label);
                }
                64..=191 => return Err(MdnsRefused::NameMalformed),
                192..=255 => {
                    let low = reader.u8()?;
                    let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                    pointers += 1;
                    if target < HEADER_BYTES || target >= segment || pointers > MAX_POINTERS {
                        return Err(MdnsRefused::PointerRefused);
                    }
                    let data = self.data;
                    elsewhere = Some(Reader {
                        data,
                        at: target,
                        end: segment,
                    });
                    segment = target;
                }
            }
        }
    }

    /// The next record, or `None` when it is not one of ours.
    fn record(&mut self) -> Result<Option<MdnsRecord>, MdnsRefused> {
        let name = self.name()?;
        let kind = self.u16()?;
        let class = self.u16()? & !TOP_BIT;
        let ttl = self.u32()?;
        let length = usize::from(self.u16()?);
        let start = self.at;
        self.take(length)?;
        if class != CLASS_IN || ttl == 0 {
            return Ok(None);
        }
        let mut body = Reader {
            data: self.data,
            at: start,
            end: self.at,
        };
        let record = match kind {
            TYPE_PTR if name.wire.eq_ignore_ascii_case(SERVICE) => {
                let instance = body.rdata(Self::name)?;
                body.finished()?;
                instance
                    .is_instance()
                    .then_some(MdnsRecord::Instance { instance })
            }
            TYPE_SRV if name.is_instance() => {
                body.rdata(Self::u32)?; // Priority and weight.
                let port = body.rdata(Self::u16)?;
                let host = body.rdata(Self::name)?;
                body.finished()?;
                (port != 0 && host.is_under(LOCAL)).then_some(MdnsRecord::Service {
                    instance: name,
                    host,
                    port,
                })
            }
            TYPE_TXT if name.is_instance() => {
                let mut strings = Vec::new();
                while body.at < body.end {
                    let length = usize::from(body.rdata(Self::u8)?);
                    let string = body.rdata(|body| body.take(length))?;
                    if !string.is_empty() && strings.len() < MAX_STRINGS {
                        strings.push(string.to_vec());
                    }
                }
                Some(MdnsRecord::Text {
                    instance: name,
                    strings,
                })
            }
            TYPE_A => {
                let address = IpAddr::V4(Ipv4Addr::from(body.rdata(Self::array::<4>)?));
                body.finished()?;
                address_record(name, address)
            }
            TYPE_AAAA => {
                let address = IpAddr::V6(Ipv6Addr::from(body.rdata(Self::array::<16>)?));
                body.finished()?;
                address_record(name, address)
            }
            _ => None,
        };
        Ok(record)
    }

    /// Reads part of a record's data. Running out there means that the
    /// record's length is wrong, not that the datagram was cut.
    fn rdata<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, MdnsRefused>,
    ) -> Result<T, MdnsRefused> {
        read(self).map_err(|error| match error {
            MdnsRefused::Truncated => MdnsRefused::RecordMalformed,
            other => other,
        })
    }

    fn finished(&self) -> Result<(), MdnsRefused> {
        if self.at == self.end {
            Ok(())
        } else {
            Err(MdnsRefused::RecordMalformed)
        }
    }
}

fn address_record(host: DnsName, address: IpAddr) -> Option<MdnsRecord> {
    (host.is_under(LOCAL) && is_dialable(address)).then_some(MdnsRecord::Address { host, address })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name from labels, uncompressed.
    fn wire(labels: &[&str]) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in labels {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }

    fn name(labels: &[&str]) -> DnsName {
        DnsName { wire: wire(labels) }
    }

    fn instance(label: &str) -> DnsName {
        name(&[label, "_smb", "_tcp", "local"])
    }

    /// One record with the class of a unique record and a TTL of 120 s.
    fn record(name: &[u8], kind: u16, rdata: &[u8]) -> Vec<u8> {
        record_with(name, kind, CLASS_IN | TOP_BIT, 120, rdata)
    }

    fn record_with(name: &[u8], kind: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut bytes = name.to_vec();
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&class.to_be_bytes());
        bytes.extend_from_slice(&ttl.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(rdata);
        bytes
    }

    fn srv(port: u16, host: &[u8]) -> Vec<u8> {
        let mut rdata = vec![0; 4];
        rdata.extend_from_slice(&port.to_be_bytes());
        rdata.extend_from_slice(host);
        rdata
    }

    fn message(flags: u16, counts: [u16; 4], body: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0, 0];
        bytes.extend_from_slice(&flags.to_be_bytes());
        for count in counts {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        bytes.extend(body.iter().flatten());
        bytes
    }

    fn answer(records: &[Vec<u8>]) -> Vec<u8> {
        let count = u16::try_from(records.len()).unwrap();
        message(0x8400, [0, count, 0, 0], records)
    }

    /// A PTR answer with SRV, TXT, A and AAAA beside it, names compressed the
    /// way responders do it: offsets are into this message.
    fn compressed() -> Vec<u8> {
        // 12: _smb._tcp.local; its record data, the instance, is at 39.
        let ptr = record_with(SERVICE, TYPE_PTR, CLASS_IN, 4500, b"\x03NAS\xc0\x0c");
        assert_eq!(12 + ptr.len(), 45);
        // SRV data starts at 57, so the host is at 63 and "local" at 22.
        let service = record(b"\xc0\x27", TYPE_SRV, &srv(445, b"\x03nas\xc0\x16"));
        let text = record(b"\xc0\x27", TYPE_TXT, b"\x00");
        let v4 = record(b"\xc0\x3f", TYPE_A, &[192, 168, 1, 20]);
        let v6 = record(
            b"\xc0\x3f",
            TYPE_AAAA,
            &"fe80::1".parse::<Ipv6Addr>().unwrap().octets(),
        );
        message(0x8400, [0, 1, 0, 4], &[ptr, service, text, v4, v6])
    }

    #[test]
    fn the_browse_query_is_one_question() {
        let mut expected = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        expected.extend_from_slice(b"\x04_smb\x04_tcp\x05local\x00\x00\x0c\x00\x01");
        assert_eq!(browse_query(MdnsReply::Multicast), expected);
        let class = expected.len() - 2;
        expected[class] = 0x80;
        assert_eq!(browse_query(MdnsReply::Unicast), expected);
    }

    #[test]
    fn a_follow_up_asks_for_what_is_missing() {
        let query = follow_up_query(&[
            MdnsQuestion::Service {
                instance: instance("NAS"),
            },
            MdnsQuestion::Addresses {
                host: name(&["nas", "local"]),
            },
        ]);
        let mut expected = vec![0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0];
        expected.extend_from_slice(b"\x03NAS\x04_smb\x04_tcp\x05local\x00\x00\x21\x00\x01");
        expected.extend_from_slice(b"\x03nas\x05local\x00\x00\x01\x00\x01");
        expected.extend_from_slice(b"\x03nas\x05local\x00\x00\x1c\x00\x01");
        assert_eq!(query, expected);
        assert_eq!(parse_response(&query), Err(MdnsRefused::Query));
    }

    #[test]
    fn a_follow_up_is_bounded() {
        let long = "x".repeat(63);
        let host = name(&[&long, &long, &long, "local"]);
        let query = follow_up_query(&vec![MdnsQuestion::Addresses { host }; 100]);
        assert!(query.len() <= MAX_QUERY_BYTES, "{}", query.len());
        let short = MdnsQuestion::Service {
            instance: instance("a"),
        };
        assert_eq!(follow_up_query(&vec![short; 100])[5], 8);
    }

    #[test]
    fn a_compressed_answer_gives_every_record() {
        let host = name(&["nas", "local"]);
        assert_eq!(
            parse_response(&compressed()).unwrap(),
            [
                MdnsRecord::Instance {
                    instance: instance("NAS")
                },
                MdnsRecord::Service {
                    instance: instance("NAS"),
                    host: host.clone(),
                    port: 445
                },
                MdnsRecord::Text {
                    instance: instance("NAS"),
                    strings: Vec::new()
                },
                MdnsRecord::Address {
                    host: host.clone(),
                    address: "192.168.1.20".parse().unwrap()
                },
                MdnsRecord::Address {
                    host,
                    address: "fe80::1".parse().unwrap()
                },
            ]
        );
    }

    #[test]
    fn a_repeated_question_is_passed_over() {
        let mut question = SERVICE.to_vec();
        question.extend_from_slice(&[0, 12, 0, 1]);
        let ptr = record_with(b"\xc0\x0c", TYPE_PTR, CLASS_IN, 10, b"\x01a\xc0\x0c");
        let read = parse_response(&message(0x8400, [1, 1, 0, 0], &[question, ptr]));
        assert_eq!(
            read.unwrap(),
            [MdnsRecord::Instance {
                instance: instance("a")
            }]
        );
    }

    #[test]
    fn every_prefix_is_refused_and_every_changed_byte_is_survived() {
        let whole = compressed();
        for length in 0..whole.len() {
            assert_eq!(
                parse_response(&whole[..length]),
                Err(MdnsRefused::Truncated),
                "{length} bytes"
            );
        }
        for at in 0..whole.len() {
            for value in [0x00, 0x01, 0x3f, 0x40, 0x7f, 0xc0, 0xff] {
                let mut changed = whole.clone();
                changed[at] = value;
                let _ = parse_response(&changed);
            }
        }
    }

    #[test]
    fn records_for_other_things_are_left_out() {
        let smb = wire(&["a", "_smb", "_tcp", "local"]);
        let ours = wire(&["h", "local"]);
        for left_out in [
            // Another service, another domain, and an instance of two labels.
            record(
                &wire(&["_http", "_tcp", "local"]),
                TYPE_PTR,
                &wire(&["a", "_http", "_tcp", "local"]),
            ),
            record(SERVICE, TYPE_PTR, &wire(&["a", "_http", "_tcp", "local"])),
            record(SERVICE, TYPE_PTR, SERVICE),
            record(
                SERVICE,
                TYPE_PTR,
                &wire(&["a", "b", "_smb", "_tcp", "local"]),
            ),
            // Another class, and a goodbye.
            record_with(SERVICE, TYPE_PTR, 3, 120, &smb),
            record_with(SERVICE, TYPE_PTR, CLASS_IN, 0, &smb),
            // No port, and a host outside "local".
            record(&smb, TYPE_SRV, &srv(0, &ours)),
            record(&smb, TYPE_SRV, &srv(445, &wire(&["example", "com"]))),
            record(&smb, TYPE_SRV, &srv(445, b"\x00")),
            // A label whose text looks like the end of a name.
            record(&smb, TYPE_SRV, &srv(445, &wire(&["x\u{5}local"]))),
            // Addresses nobody can connect to.
            record(&ours, TYPE_A, &[127, 0, 0, 1]),
            record(&ours, TYPE_A, &[0, 0, 0, 0]),
            record(&ours, TYPE_A, &[224, 0, 0, 1]),
            record(&ours, TYPE_A, &[255, 255, 255, 255]),
            record(&ours, TYPE_AAAA, &Ipv6Addr::LOCALHOST.octets()),
            record(
                &ours,
                TYPE_AAAA,
                &Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped().octets(),
            ),
            // A kind that is not used, with data of any shape.
            record(&ours, 47, &[0xff; 9]),
        ] {
            assert_eq!(parse_response(&answer(&[left_out])), Ok(Vec::new()));
        }
    }

    #[test]
    fn names_match_in_any_case() {
        let ptr = record(
            &wire(&["_SMB", "_TCP", "Local"]),
            TYPE_PTR,
            &wire(&["Nas", "_smb", "_TCP", "LOCAL"]),
        );
        let read = parse_response(&answer(&[ptr])).unwrap();
        assert_eq!(
            read,
            [MdnsRecord::Instance {
                instance: instance("nAS")
            }]
        );
    }

    #[test]
    fn pointers_only_lead_backwards() {
        // The first record's name is at 12, its data at 22 + the name's length.
        for name in [
            &b"\xc0\x0c"[..],      // To itself.
            b"\x01a\xc0\x0c",      // To the start of the same name.
            b"\x01a\xc0\x0e",      // Into the same name.
            b"\xc0\x40",           // Forwards.
            b"\xff\xff",           // Past the end.
            b"\xc0\x00",           // Into the header.
            b"\x01a\x01b\xc0\x0e", // To its own second label.
        ] {
            assert_eq!(
                parse_response(&answer(&[record(name, TYPE_A, &[10, 0, 0, 1])])),
                Err(MdnsRefused::PointerRefused),
                "{name:?}"
            );
        }
        for name in [&b"\x40"[..], b"\x80\x00"] {
            assert_eq!(
                parse_response(&answer(&[record(name, TYPE_A, &[10, 0, 0, 1])])),
                Err(MdnsRefused::NameMalformed)
            );
        }
    }

    #[test]
    fn a_long_chain_of_pointers_is_refused() {
        // Data of a kind that is not used holds pointers, each to the one before.
        let chain = |links: usize| {
            let mut data = b"\x00".to_vec();
            let start = 12 + 1 + 10;
            for link in 0..links {
                let target = if link == 0 {
                    start
                } else {
                    start + 2 * link - 1
                };
                data.extend_from_slice(&(0xc000 | u16::try_from(target).unwrap()).to_be_bytes());
            }
            let last = start + 2 * links - 1;
            let pointer = (0xc000 | u16::try_from(last).unwrap()).to_be_bytes();
            answer(&[
                record(b"\x00", 47, &data),
                record(&pointer, TYPE_A, &[10, 0, 0, 1]),
            ])
        };
        assert_eq!(parse_response(&chain(31)), Ok(Vec::new()));
        assert_eq!(parse_response(&chain(32)), Err(MdnsRefused::PointerRefused));
    }

    #[test]
    fn a_name_is_at_most_255_bytes() {
        let long = "x".repeat(63);
        let fits = wire(&[&long, &long, &long, &"x".repeat(55), "local"]);
        assert_eq!(fits.len(), 255);
        let a = [10, 0, 0, 1];
        let read = parse_response(&answer(&[record(&fits, TYPE_A, &a)]));
        assert_eq!(read.unwrap().len(), 1);
        let over = wire(&[&long, &long, &long, &"x".repeat(56), "local"]);
        assert_eq!(
            parse_response(&answer(&[record(&over, TYPE_A, &a)])),
            Err(MdnsRefused::NameTooLong)
        );
    }

    #[test]
    fn a_wrong_record_length_is_refused() {
        let host = wire(&["h", "local"]);
        let instance = wire(&["a", "_smb", "_tcp", "local"]);
        let mut trailing = instance.clone();
        trailing.push(0);
        for bad in [
            record(&host, TYPE_A, &[10, 0, 0]),
            record(&host, TYPE_A, &[10, 0, 0, 1, 1]),
            record(&host, TYPE_AAAA, &[0xfd; 15]),
            record(&instance, TYPE_SRV, &[0; 6]),
            record(&instance, TYPE_TXT, b"\x05ab"),
            record(SERVICE, TYPE_PTR, &trailing),
            record(SERVICE, TYPE_PTR, &instance[..instance.len() - 1]),
        ] {
            assert_eq!(
                parse_response(&answer(&[bad])),
                Err(MdnsRefused::RecordMalformed)
            );
        }
    }

    #[test]
    fn counts_and_sizes_are_bounded() {
        assert_eq!(
            parse_response(&message(0x8400, [u16::MAX; 4], &[])),
            Err(MdnsRefused::TooManyRecords)
        );
        assert_eq!(
            parse_response(&message(0x8400, [0, 257, 0, 0], &[])),
            Err(MdnsRefused::TooManyRecords)
        );
        assert_eq!(
            parse_response(&message(0x8400, [0, 256, 0, 0], &[])),
            Err(MdnsRefused::Truncated)
        );
        let mut large = answer(&[]);
        large.resize(MAX_DATAGRAM, 0);
        assert_eq!(parse_response(&large), Ok(Vec::new()));
        large.push(0);
        assert_eq!(parse_response(&large), Err(MdnsRefused::TooLarge));
        let strings = record(
            &wire(&["a", "_smb", "_tcp", "local"]),
            TYPE_TXT,
            &b"\x01x".repeat(100),
        );
        let read = parse_response(&answer(&[strings])).unwrap();
        assert!(matches!(&read[..], [MdnsRecord::Text { strings, .. }] if strings.len() == 32));
    }

    #[test]
    fn only_a_successful_standard_answer_is_read() {
        for (flags, why) in [
            (0x0000, MdnsRefused::Query),
            (0x8c00, MdnsRefused::NotAnAnswer),
            (0x8403, MdnsRefused::NotAnAnswer),
        ] {
            assert_eq!(parse_response(&message(flags, [0; 4], &[])), Err(why));
        }
    }
}
