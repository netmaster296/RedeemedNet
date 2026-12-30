//! Opt-in hardened RFC 1035 `:53` UDP / RFC 8484 DoH compatibility bridge
//! (`LegacyDnsStub`, `SEC-NAME-05`).
//!
//! **SECURITY DEFAULT:** Disabled by default (`LegacyDnsConfig::default().enabled == false`).
//! Enforces strict zero-panic RFC 1035 parsing (backward-only compression pointers,
//! zero loops, zero forward/OOB pointers, label `<= 63B`, name `<= 255B`, bounded
//! `QDCOUNT`/`RR` counts, checked `RDLENGTH`) and UDP anti-amplification truncation (`TC=1`).

use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use rnet_core::traits::{NameResolver, ResolvedRecord};

use crate::error::NameError;

/// Standard RFC 1035 DNS header length (12 bytes).
pub const DNS_HEADER_LEN: usize = 12;
/// Maximum untrusted input DNS message accepted by the parser.
pub const MAX_DNS_INPUT_BYTES: usize = 4_096;
/// Maximum classic RFC 1035 UDP response cap (512 bytes).
pub const DEFAULT_MAX_UDP_RESPONSE_BYTES: usize = 512;
/// Maximum DoH (RFC 8484 wire) response cap.
pub const DEFAULT_MAX_DOH_RESPONSE_BYTES: usize = 4_096;
/// Hard cap on `QDCOUNT` checked BEFORE allocating any Vec (defeats `QDCOUNT=65535`).
pub const MAX_QDCOUNT: usize = 4;
/// Hard cap on total resource records (`ANCOUNT + NSCOUNT + ARCOUNT`) checked BEFORE allocating.
pub const MAX_RR_TOTAL: usize = 32;
/// Maximum compression pointer jumps permitted while parsing a single domain name.
pub const MAX_POINTER_JUMPS: usize = 16;
/// RFC 1035 maximum label length in octets.
pub const RFC1035_MAX_LABEL_LEN: usize = 63;
/// RFC 1035 maximum total wire domain name length in octets (including length bytes & root 0).
pub const RFC1035_MAX_NAME_LEN: usize = 255;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_IXFR: u16 = 251;
pub const QTYPE_AXFR: u16 = 252;
pub const QTYPE_ANY: u16 = 255;
pub const QCLASS_IN: u16 = 1;

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_OPCODE_MASK: u16 = 0x7800;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_REFUSED: u16 = 5;

/// Strict RFC 1035 wire parsing errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsParseError {
    PacketTooLarge,
    Truncated,
    ExcessiveQuestions,
    ExcessiveRecords,
    CompressionLoopOrForwardPointer,
    OutOfBoundsPointer,
    HeaderPointer,
    TooManyPointerJumps,
    ReservedOrOversizedLabel,
    NameTooLong,
    InvalidLabelBytes,
    InvalidRdlength,
    TrailingBytes,
}

impl fmt::Display for DnsParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DnsParseError {}

/// Parsed 12-byte RFC 1035 DNS message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn is_response(&self) -> bool {
        (self.flags & FLAG_QR) != 0
    }

    pub fn is_truncated(&self) -> bool {
        (self.flags & FLAG_TC) != 0
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0x000F
    }
}

/// Parsed RFC 1035 question entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Parsed RFC 1035 resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Fully parsed RFC 1035 DNS message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

#[inline]
fn read_be_u16(pkt: &[u8], offset: usize) -> Result<u16, DnsParseError> {
    let end = offset.checked_add(2).ok_or(DnsParseError::Truncated)?;
    let slice = pkt.get(offset..end).ok_or(DnsParseError::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_be_u32(pkt: &[u8], offset: usize) -> Result<u32, DnsParseError> {
    let end = offset.checked_add(4).ok_or(DnsParseError::Truncated)?;
    let slice = pkt.get(offset..end).ok_or(DnsParseError::Truncated)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Strict zero-panic RFC 1035 domain name parser (`SEC-NAME-05`).
///
/// Enforces:
/// - Backward-only compression pointers (`12 <= ptr < min_offset`) — mathematically
///   eliminates self-loops (`0xC0 0x0C`), mutual cycles, forward pointers, header
///   pointers (`0xC0 0x00`), and OOB pointers (`0xC0 0xFF`)!
/// - `MAX_POINTER_JUMPS = 16` defense-in-depth jump ceiling.
/// - Rejects reserved label prefix bits (`0x40..=0xBF`, including > 63B labels).
/// - Cumulative decoded wire name length strictly `<= 255` octets.
pub fn parse_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), DnsParseError> {
    if start_offset >= packet.len() {
        return Err(DnsParseError::Truncated);
    }

    let mut cur = start_offset;
    let mut next_outer = start_offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut min_seen_offset = start_offset;
    let mut wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        let &len_byte = packet.get(cur).ok_or(DnsParseError::Truncated)?;
        match len_byte & 0xC0 {
            0x00 => {
                let lbl_len = len_byte as usize;
                if lbl_len == 0 {
                    // Root null terminator counts as 1 octet in RFC 1035 total length.
                    wire_len = wire_len
                        .checked_add(1)
                        .ok_or(DnsParseError::NameTooLong)?;
                    if wire_len > RFC1035_MAX_NAME_LEN {
                        return Err(DnsParseError::NameTooLong);
                    }
                    if !jumped {
                        next_outer = cur.checked_add(1).ok_or(DnsParseError::Truncated)?;
                    }
                    break;
                }
                if lbl_len > RFC1035_MAX_LABEL_LEN {
                    return Err(DnsParseError::ReservedOrOversizedLabel);
                }
                // Check total wire length including length octet + label bytes + future root octet.
                let new_wire_len = wire_len
                    .checked_add(1)
                    .and_then(|v| v.checked_add(lbl_len))
                    .ok_or(DnsParseError::NameTooLong)?;
                if new_wire_len >= RFC1035_MAX_NAME_LEN {
                    return Err(DnsParseError::NameTooLong);
                }

                let lbl_start = cur.checked_add(1).ok_or(DnsParseError::Truncated)?;
                let lbl_end = lbl_start.checked_add(lbl_len).ok_or(DnsParseError::Truncated)?;
                let raw_lbl = packet
                    .get(lbl_start..lbl_end)
                    .ok_or(DnsParseError::Truncated)?;

                // Validate ASCII printable non-control characters and reject embedded '.' (`[FINDING-NAME-4]`).
                if raw_lbl.iter().any(|&b| b < 0x21 || b > 0x7E || b == b'.') {
                    return Err(DnsParseError::InvalidLabelBytes);
                }
                let s = core::str::from_utf8(raw_lbl)
                    .map_err(|_| DnsParseError::InvalidLabelBytes)?
                    .to_ascii_lowercase();
                labels.push(s);
                wire_len = new_wire_len;
                cur = lbl_end;
            }
            0xC0 => {
                // Compression pointer: 2 bytes required.
                let &lo = packet
                    .get(cur.checked_add(1).ok_or(DnsParseError::Truncated)?)
                    .ok_or(DnsParseError::Truncated)?;
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (lo as usize);
                if ptr < DNS_HEADER_LEN {
                    return Err(DnsParseError::HeaderPointer);
                }
                if ptr >= packet.len() {
                    return Err(DnsParseError::OutOfBoundsPointer);
                }
                // Strictly backward-only jump relative to minimum offset seen so far.
                let effective_limit = if jumped { min_seen_offset } else { cur.min(min_seen_offset) };
                if ptr >= effective_limit {
                    return Err(DnsParseError::CompressionLoopOrForwardPointer);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(DnsParseError::TooManyPointerJumps);
                }
                if !jumped {
                    next_outer = cur.checked_add(2).ok_or(DnsParseError::Truncated)?;
                    jumped = true;
                }
                min_seen_offset = ptr;
                cur = ptr;
            }
            _ => {
                // 0b01xxxxxx or 0b10xxxxxx: reserved extended label types or oversized lengths >= 64.
                return Err(DnsParseError::ReservedOrOversizedLabel);
            }
        }
    }

    Ok((labels.join("."), next_outer))
}

fn parse_rr_section(
    packet: &[u8],
    offset: &mut usize,
    count: usize,
) -> Result<Vec<DnsRecord>, DnsParseError> {
    let remaining = packet.len().saturating_sub(*offset);
    if count.saturating_mul(11) > remaining {
        return Err(DnsParseError::Truncated);
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let (name, next_off) = parse_dns_name(packet, *offset)?;
        let rtype = read_be_u16(packet, next_off)?;
        let rclass = read_be_u16(packet, next_off.checked_add(2).ok_or(DnsParseError::Truncated)?)?;
        let ttl = read_be_u32(packet, next_off.checked_add(4).ok_or(DnsParseError::Truncated)?)?;
        let rdlength = read_be_u16(
            packet,
            next_off.checked_add(8).ok_or(DnsParseError::Truncated)?,
        )? as usize;

        let rdata_start = next_off.checked_add(10).ok_or(DnsParseError::Truncated)?;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(DnsParseError::InvalidRdlength)?;
        let rdata_slice = packet
            .get(rdata_start..rdata_end)
            .ok_or(DnsParseError::InvalidRdlength)?;
        records.push(DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata: rdata_slice.to_vec(),
        });
        *offset = rdata_end;
    }
    Ok(records)
}

/// Strictly parse an untrusted RFC 1035 DNS packet with zero panics and bounded allocations (`SEC-NAME-05`).
pub fn parse_dns_message(packet: &[u8]) -> Result<DnsMessage, DnsParseError> {
    if packet.len() > MAX_DNS_INPUT_BYTES {
        return Err(DnsParseError::PacketTooLarge);
    }
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsParseError::Truncated);
    }

    let header = DnsHeader {
        id: read_be_u16(packet, 0)?,
        flags: read_be_u16(packet, 2)?,
        qdcount: read_be_u16(packet, 4)?,
        ancount: read_be_u16(packet, 6)?,
        nscount: read_be_u16(packet, 8)?,
        arcount: read_be_u16(packet, 10)?,
    };

    // Pre-allocation bounds check: defeats QDCOUNT=65535 and ANCOUNT=65535 floods in O(1)!
    let qd = header.qdcount as usize;
    if qd > MAX_QDCOUNT {
        return Err(DnsParseError::ExcessiveQuestions);
    }
    let total_rr = (header.ancount as usize)
        .saturating_add(header.nscount as usize)
        .saturating_add(header.arcount as usize);
    if total_rr > MAX_RR_TOTAL {
        return Err(DnsParseError::ExcessiveRecords);
    }

    let mut offset = DNS_HEADER_LEN;
    if qd.saturating_mul(5) > packet.len().saturating_sub(offset) {
        return Err(DnsParseError::Truncated);
    }
    let mut questions = Vec::with_capacity(qd);
    for _ in 0..qd {
        let (name, next_off) = parse_dns_name(packet, offset)?;
        let qtype = read_be_u16(packet, next_off)?;
        let qclass = read_be_u16(packet, next_off.checked_add(2).ok_or(DnsParseError::Truncated)?)?;
        offset = next_off.checked_add(4).ok_or(DnsParseError::Truncated)?;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }

    let answers = parse_rr_section(packet, &mut offset, header.ancount as usize)?;
    let authorities = parse_rr_section(packet, &mut offset, header.nscount as usize)?;
    let additionals = parse_rr_section(packet, &mut offset, header.arcount as usize)?;
    if offset != packet.len() {
        return Err(DnsParseError::TrailingBytes);
    }

    Ok(DnsMessage {
        header,
        questions,
        answers,
        authorities,
        additionals,
    })
}

/// Encode a canonical domain name into uncompressed RFC 1035 wire labels.
pub fn encode_dns_name(name: &str) -> Result<Vec<u8>, NameError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Ok(vec![0u8]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > RFC1035_MAX_LABEL_LEN {
            return Err(NameError::InvalidName("DNS label length out of bounds"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0u8);
    if out.len() > RFC1035_MAX_NAME_LEN {
        return Err(NameError::InvalidName("DNS wire name exceeds 255 octets"));
    }
    Ok(out)
}

/// Build a valid RFC 1035 standard query packet (helper for clients & tests).
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, NameError> {
    let qname = encode_dns_name(name)?;
    let mut buf = Vec::with_capacity(DNS_HEADER_LEN + qname.len() + 4);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&FLAG_RD.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&qname);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(buf)
}

// =========================================================================
// Opt-In Hardened Legacy RFC 1035 :53 / DoH Compatibility Bridge
// =========================================================================

/// Format used when synthesizing legacy DNS `TXT` records from a verified `ResolvedRecord`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LegacyTxtFormat {
    /// Full cryptographic metadata (`v=rnet1 node=... as=... ed=... x=...`).
    #[default]
    Full,
    /// Compact SMT-verified proof string (`v=rnet1 node=<hex16> as=AS<id> epoch=<n> smt=verified`),
    /// always strictly `<= 255` bytes for classic UDP compatibility.
    CompactProof,
}

/// Configuration for `LegacyDnsStub`.
///
/// **`enabled` defaults to `false`** (fail-closed opt-in per `SEC-NAME-05` & Aegis `[F13]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyDnsConfig {
    /// Disabled by default (`false`). Must be explicitly opted in to serve `:53` / DoH.
    pub enabled: bool,
    /// Hard UDP response size ceiling in bytes (default `512`).
    pub max_udp_response_bytes: usize,
    /// Hard UDP anti-amplification factor relative to query size (default `2` — sets `TC=1`
    /// whenever full response would exceed `query.len() * ratio`, and forces `<= query.len()` on `ANY`).
    pub max_udp_amplification_ratio: usize,
    /// Hard DoH wire response ceiling in bytes (default `4096`).
    pub max_doh_response_bytes: usize,
    /// TTL (seconds) stamped on synthesized legacy answers.
    pub default_ttl_secs: u32,
    /// Format used for synthesized `TXT` answers (default `LegacyTxtFormat::Full`).
    pub txt_format: LegacyTxtFormat,
}

impl Default for LegacyDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_udp_response_bytes: DEFAULT_MAX_UDP_RESPONSE_BYTES,
            max_udp_amplification_ratio: 2,
            max_doh_response_bytes: DEFAULT_MAX_DOH_RESPONSE_BYTES,
            default_ttl_secs: 60,
            txt_format: LegacyTxtFormat::Full,
        }
    }
}

/// Hardened opt-in legacy RFC 1035 `:53` UDP / DoH compatibility bridge (`SEC-NAME-05`).
#[derive(Clone, Debug, Default)]
pub struct LegacyDnsStub {
    config: LegacyDnsConfig,
}

impl LegacyDnsStub {
    /// Construct a new bridge with hardened defaults (`enabled: false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct with explicit configuration (clamps unsafe caps defensively).
    pub fn with_config(mut config: LegacyDnsConfig) -> Self {
        config.max_udp_response_bytes = config
            .max_udp_response_bytes
            .clamp(DNS_HEADER_LEN, DEFAULT_MAX_UDP_RESPONSE_BYTES);
        let max_amp_ceil = match config.txt_format {
            LegacyTxtFormat::Full => 3,
            LegacyTxtFormat::CompactProof => 5,
        };
        config.max_udp_amplification_ratio = config.max_udp_amplification_ratio.clamp(1, max_amp_ceil);
        config.max_doh_response_bytes = config
            .max_doh_response_bytes
            .clamp(DNS_HEADER_LEN, DEFAULT_MAX_DOH_RESPONSE_BYTES);
        Self { config }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &LegacyDnsConfig {
        &self.config
    }

    /// Explicitly opt in to enabling the legacy bridge.
    pub fn enable(&mut self) {
        self.config.enabled = true;
    }

    /// Disable the legacy bridge.
    pub fn disable(&mut self) {
        self.config.enabled = false;
    }

    /// Handle a legacy `:53` UDP DNS query packet with strict RFC 1035 validation
    /// and `TC=1` anti-amplification enforcement (`SEC-NAME-05`).
    pub fn handle_udp_query<R: NameResolver>(
        &self,
        resolver: &mut R,
        query: &[u8],
        now_unix: u64,
    ) -> Result<Vec<u8>, NameError> {
        if !self.config.enabled {
            return Err(NameError::LegacyDisabled);
        }
        let msg = parse_dns_message(query)
            .map_err(|_| NameError::MalformedPacket("invalid RFC 1035 UDP query"))?;
        if msg.header.is_response()
            || (msg.header.flags & FLAG_OPCODE_MASK) != 0
            || msg.questions.len() != 1
            || msg.header.ancount != 0
            || msg.header.nscount != 0
            || !query_additionals_valid(&msg)
        {
            return Err(NameError::MalformedPacket(
                "query must have QR=0, OPCODE=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, and <=1 root OPT additional",
            ));
        }
        let q = &msg.questions[0];

        // RFC 8482 / anti-amplification: ANY/AXFR/IXFR over UDP gets immediate TC=1, 0 answers, <= query.len()!
        if matches!(q.qtype, QTYPE_ANY | QTYPE_AXFR | QTYPE_IXFR) {
            return Ok(build_truncated_response(
                msg.header.id,
                msg.header.flags,
                q,
                query.len().min(self.config.max_udp_response_bytes),
            ));
        }

        let udp_budget = self
            .config
            .max_udp_response_bytes
            .min(
                query
                    .len()
                    .saturating_mul(self.config.max_udp_amplification_ratio)
                    .max(DNS_HEADER_LEN),
            );

        self.build_response(resolver, &msg.header, q, now_unix, udp_budget, true)
    }

    /// Handle an RFC 8484 DNS-over-HTTPS (DoH) wire query (still disabled by default!).
    pub fn handle_doh_query<R: NameResolver>(
        &self,
        resolver: &mut R,
        query: &[u8],
        now_unix: u64,
    ) -> Result<Vec<u8>, NameError> {
        if !self.config.enabled {
            return Err(NameError::LegacyDisabled);
        }
        let msg = parse_dns_message(query)
            .map_err(|_| NameError::MalformedPacket("invalid RFC 1035 DoH query"))?;
        if msg.header.is_response()
            || (msg.header.flags & FLAG_OPCODE_MASK) != 0
            || msg.questions.len() != 1
            || msg.header.ancount != 0
            || msg.header.nscount != 0
            || !query_additionals_valid(&msg)
        {
            return Err(NameError::MalformedPacket(
                "query must have QR=0, OPCODE=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, and <=1 root OPT additional",
            ));
        }
        let q = &msg.questions[0];
        self.build_response(
            resolver,
            &msg.header,
            q,
            now_unix,
            self.config.max_doh_response_bytes,
            false,
        )
    }

    fn build_response<R: NameResolver>(
        &self,
        resolver: &mut R,
        req_hdr: &DnsHeader,
        q: &DnsQuestion,
        now_unix: u64,
        max_bytes: usize,
        is_udp: bool,
    ) -> Result<Vec<u8>, NameError> {
        let qname_wire = encode_dns_name(&q.name)?;
        let rd_bit = req_hdr.flags & FLAG_RD;

        if q.qclass != QCLASS_IN {
            return Ok(encode_dns_response(
                req_hdr.id,
                FLAG_QR | rd_bit | RCODE_NXDOMAIN,
                &qname_wire,
                q.qtype,
                q.qclass,
                &[],
                max_bytes,
                is_udp,
            ));
        }

        match resolver.resolve(&q.name, now_unix) {
            Ok(rec) => {
                let remaining_secs = rec
                    .valid_until_unix
                    .saturating_sub(now_unix)
                    .min(u32::MAX as u64) as u32;
                let clamped_ttl = self.config.default_ttl_secs.min(remaining_secs);
                let rrs = synthesize_rrs(&rec, q.qtype, clamped_ttl, self.config.txt_format);
                Ok(encode_dns_response(
                    req_hdr.id,
                    FLAG_QR | rd_bit | RCODE_NOERROR,
                    &qname_wire,
                    q.qtype,
                    q.qclass,
                    &rrs,
                    max_bytes,
                    is_udp,
                ))
            }
            Err(_) => {
                // Non-oracle error response: never leak internal auth/SMT/rollback details (`SEC-ALL-03`).
                let rcode = RCODE_NXDOMAIN;
                Ok(encode_dns_response(
                    req_hdr.id,
                    FLAG_QR | rd_bit | rcode,
                    &qname_wire,
                    q.qtype,
                    q.qclass,
                    &[],
                    max_bytes,
                    is_udp,
                ))
            }
        }
    }
}

fn query_additionals_valid(msg: &DnsMessage) -> bool {
    msg.additionals.len() <= 1
        && msg
            .additionals
            .iter()
            .all(|rr| rr.rtype == QTYPE_OPT && rr.name.is_empty())
}

fn parse_locator_ipv4(hint: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = hint.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if let Ok(sa) = hint.parse::<SocketAddrV4>() {
        return Some(*sa.ip());
    }
    None
}

fn parse_locator_ipv6(hint: &str) -> Option<Ipv6Addr> {
    if let Ok(ip) = hint.parse::<Ipv6Addr>() {
        return Some(ip);
    }
    if let Ok(sa) = hint.parse::<SocketAddrV6>() {
        return Some(*sa.ip());
    }
    None
}

fn synthesize_rrs(
    rec: &ResolvedRecord,
    qtype: u16,
    ttl: u32,
    txt_format: LegacyTxtFormat,
) -> Vec<(u16, u16, u32, Vec<u8>)> {
    let mut rrs = Vec::new();
    match qtype {
        QTYPE_A => {
            if let Some(ref hint) = rec.locator_hint {
                if let Some(ip) = parse_locator_ipv4(hint) {
                    rrs.push((QTYPE_A, QCLASS_IN, ttl, ip.octets().to_vec()));
                }
            }
        }
        QTYPE_AAAA => {
            if let Some(ref hint) = rec.locator_hint {
                if let Some(ip) = parse_locator_ipv6(hint) {
                    rrs.push((QTYPE_AAAA, QCLASS_IN, ttl, ip.octets().to_vec()));
                }
            }
        }
        QTYPE_TXT => {
            let txt_body = match txt_format {
                LegacyTxtFormat::Full => format!(
                    "v=rnet1 node={} as={} ed={} x={}",
                    rec.target_node,
                    rec.target_as.0,
                    hex::encode(rec.ed25519_pub),
                    hex::encode(rec.x25519_pub)
                ),
                LegacyTxtFormat::CompactProof => format!(
                    "v=rnet1 node={} as=AS{} epoch={} smt=verified",
                    rec.target_node.short_hex(),
                    rec.target_as.0,
                    rec.epoch.0
                ),
            };
            // Encode RFC 1035 TXT character-strings (each chunk <= 255 bytes).
            let mut rdata = Vec::new();
            for chunk in txt_body.as_bytes().chunks(255) {
                rdata.push(chunk.len() as u8);
                rdata.extend_from_slice(chunk);
            }
            rrs.push((QTYPE_TXT, QCLASS_IN, ttl, rdata));
        }
        _ => {}
    }
    rrs
}

/// Build a minimal bounded `REFUSED` (`RCODE 5`, optionally with `TC=1`) response
/// guaranteed strictly `<= max_bytes` (anti-amplification for non-`.rnet` and `ANY` queries).
pub fn build_refused_response(
    id: u16,
    req_flags: u16,
    q: &DnsQuestion,
    max_bytes: usize,
    set_tc: bool,
) -> Vec<u8> {
    let rd_bit = req_flags & FLAG_RD;
    let tc_bit = if set_tc { FLAG_TC } else { 0 };
    let flags = FLAG_QR | tc_bit | rd_bit | RCODE_REFUSED;
    let qname_wire = encode_dns_name(&q.name).unwrap_or_else(|_| vec![0u8]);
    let question_len = qname_wire.len() + 4;
    if DNS_HEADER_LEN + question_len <= max_bytes {
        let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_len);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&qname_wire);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
        out
    } else {
        let mut out = Vec::with_capacity(DNS_HEADER_LEN);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }
}

fn build_truncated_response(
    id: u16,
    req_flags: u16,
    q: &DnsQuestion,
    max_bytes: usize,
) -> Vec<u8> {
    let rd_bit = req_flags & FLAG_RD;
    let flags = FLAG_QR | FLAG_TC | rd_bit | RCODE_NOERROR;
    let qname_wire = encode_dns_name(&q.name).unwrap_or_else(|_| vec![0u8]);
    let question_len = qname_wire.len() + 4;
    if DNS_HEADER_LEN + question_len <= max_bytes {
        let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_len);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&qname_wire);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
        out
    } else {
        let mut out = Vec::with_capacity(DNS_HEADER_LEN);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT=0 to guarantee <= max_bytes
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_dns_response(
    id: u16,
    base_flags: u16,
    qname_wire: &[u8],
    qtype: u16,
    qclass: u16,
    rrs: &[(u16, u16, u32, Vec<u8>)],
    max_bytes: usize,
    truncate_with_tc: bool,
) -> Vec<u8> {
    let question_len = qname_wire.len() + 4;
    if DNS_HEADER_LEN + question_len > max_bytes {
        let flags = if truncate_with_tc {
            base_flags | FLAG_TC
        } else {
            base_flags
        };
        let mut out = Vec::with_capacity(DNS_HEADER_LEN);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        return out;
    }

    let mut body = Vec::with_capacity(max_bytes.min(512));
    body.extend_from_slice(qname_wire);
    body.extend_from_slice(&qtype.to_be_bytes());
    body.extend_from_slice(&qclass.to_be_bytes());

    let mut ancount: u16 = 0;
    let mut truncated = false;

    for (rtype, rclass, ttl, rdata) in rrs {
        if rdata.len() > u16::MAX as usize {
            truncated = true;
            break;
        }
        // Use safe backward compression pointer `0xC0 0x0C` pointing to the question QNAME at offset 12!
        let rr_len = 2 + 2 + 2 + 4 + 2 + rdata.len();
        if DNS_HEADER_LEN + body.len() + rr_len > max_bytes {
            truncated = true;
            break;
        }
        body.extend_from_slice(&[0xC0, 0x0C]);
        body.extend_from_slice(&rtype.to_be_bytes());
        body.extend_from_slice(&rclass.to_be_bytes());
        body.extend_from_slice(&ttl.to_be_bytes());
        body.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        body.extend_from_slice(rdata);
        ancount = ancount.saturating_add(1);
    }

    let flags = if truncated && truncate_with_tc {
        base_flags | FLAG_TC
    } else {
        base_flags
    };

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + body.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&body);
    out
}
