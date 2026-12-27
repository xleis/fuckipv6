use std::net::IpAddr;

use super::checksum::Checksum;
use super::{PROTO_TCP, ParseError, emit_ip_header};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

const FIXED_LEN: usize = 20;
const MAX_OPTIONS: usize = 40;
const MAX_SACK_BLOCKS: usize = 4;
const MAX_WSCALE: u8 = 14;

const KIND_EOL: u8 = 0;
const KIND_NOP: u8 = 1;
const KIND_MSS: u8 = 2;
const KIND_WS: u8 = 3;
const KIND_SACK_PERMITTED: u8 = 4;
const KIND_SACK: u8 = 5;
const KIND_TS: u8 = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SackBlocks {
    n: u8,
    blocks: [(u32, u32); MAX_SACK_BLOCKS],
}

impl SackBlocks {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns false when all four slots are taken.
    pub fn push(&mut self, left: u32, right: u32) -> bool {
        if usize::from(self.n) == MAX_SACK_BLOCKS {
            return false;
        }
        self.blocks[usize::from(self.n)] = (left, right);
        self.n += 1;
        true
    }

    pub fn as_slice(&self) -> &[(u32, u32)] {
        &self.blocks[..usize::from(self.n)]
    }

    pub fn len(&self) -> usize {
        usize::from(self.n)
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_permitted: bool,
    /// `(tsval, tsecr)`.
    pub timestamps: Option<(u32, u32)>,
    pub sack: SackBlocks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub urgent: u16,
    pub options: Options,
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Returns the header and the payload offset (the data offset in bytes).
pub fn parse(seg: &[u8]) -> Result<(Header, usize), ParseError> {
    if seg.len() < FIXED_LEN {
        return Err(ParseError::Malformed);
    }
    let data_off = usize::from(seg[12] >> 4) * 4;
    if data_off < FIXED_LEN || data_off > seg.len() {
        return Err(ParseError::Malformed);
    }
    let hdr = Header {
        src_port: u16::from_be_bytes([seg[0], seg[1]]),
        dst_port: u16::from_be_bytes([seg[2], seg[3]]),
        seq: be32(&seg[4..8]),
        ack: be32(&seg[8..12]),
        flags: seg[13],
        window: u16::from_be_bytes([seg[14], seg[15]]),
        urgent: u16::from_be_bytes([seg[18], seg[19]]),
        options: parse_options(&seg[FIXED_LEN..data_off]),
    };
    Ok((hdr, data_off))
}

/// Lenient per RFC 9293 §3.1: a broken option ends parsing but keeps what was already read.
fn parse_options(mut opts: &[u8]) -> Options {
    let mut o = Options::default();
    let mut seen_sack = false;
    while let Some((&kind, rest)) = opts.split_first() {
        match kind {
            KIND_EOL => break,
            KIND_NOP => {
                opts = rest;
                continue;
            }
            _ => {}
        }
        let Some(&len) = rest.first() else { break };
        let len = usize::from(len);
        if len < 2 || len > opts.len() {
            break;
        }
        let body = &opts[2..len];
        match (kind, len) {
            (KIND_MSS, 4) if o.mss.is_none() => {
                o.mss = Some(u16::from_be_bytes([body[0], body[1]]))
            }
            (KIND_WS, 3) if o.wscale.is_none() => o.wscale = Some(body[0].min(MAX_WSCALE)),
            (KIND_SACK_PERMITTED, 2) => o.sack_permitted = true,
            (KIND_TS, 10) if o.timestamps.is_none() => {
                o.timestamps = Some((be32(&body[..4]), be32(&body[4..])));
            }
            (KIND_SACK, 10 | 18 | 26 | 34) if !seen_sack => {
                seen_sack = true;
                for b in body.as_chunks::<8>().0 {
                    o.sack.push(be32(&b[..4]), be32(&b[4..]));
                }
            }
            _ => {}
        }
        opts = &opts[len..];
    }
    o
}

pub fn verify_checksum(src: IpAddr, dst: IpAddr, seg: &[u8]) -> bool {
    if src.is_ipv4() != dst.is_ipv4() || (src.is_ipv4() && seg.len() > usize::from(u16::MAX)) {
        return false;
    }
    let mut c = Checksum::pseudo(src, dst, PROTO_TCP, seg.len());
    c.add(seg);
    c.finish() == 0
}

/// Writes the options area, zero (EOL) padded to a multiple of four, and returns its length.
///
/// SYN segments carry MSS, SACK-permitted, timestamps and NOP+window scale in that order,
/// emitting only what is set. Established segments carry `NOP NOP TS` followed by
/// `NOP NOP SACK` with as many blocks as the 40-byte budget leaves room for.
fn write_options(o: &Options, syn: bool, buf: &mut [u8]) -> usize {
    let mut n = 0;
    let mut put = |b: &[u8]| {
        buf[n..n + b.len()].copy_from_slice(b);
        n += b.len();
    };
    if syn {
        if let Some(mss) = o.mss {
            put(&[KIND_MSS, 4]);
            put(&mss.to_be_bytes());
        }
        if o.sack_permitted {
            put(&[KIND_SACK_PERMITTED, 2]);
        }
        if let Some((val, ecr)) = o.timestamps {
            put(&[KIND_TS, 10]);
            put(&val.to_be_bytes());
            put(&ecr.to_be_bytes());
        }
        if let Some(ws) = o.wscale {
            put(&[KIND_NOP, KIND_WS, 3, ws]);
        }
    } else {
        let mut room = MAX_OPTIONS - 4;
        if let Some((val, ecr)) = o.timestamps {
            put(&[KIND_NOP, KIND_NOP, KIND_TS, 10]);
            put(&val.to_be_bytes());
            put(&ecr.to_be_bytes());
            room -= 12;
        }
        let k = o.sack.len().min(room / 8);
        if k > 0 {
            put(&[KIND_NOP, KIND_NOP, KIND_SACK, (2 + 8 * k) as u8]);
            for &(l, r) in &o.sack.as_slice()[..k] {
                put(&l.to_be_bytes());
                put(&r.to_be_bytes());
            }
        }
    }
    n.next_multiple_of(4)
}

pub fn header_len(opts: &Options, syn: bool) -> usize {
    let len = if syn {
        usize::from(opts.mss.is_some()) * 4
            + usize::from(opts.sack_permitted) * 2
            + usize::from(opts.timestamps.is_some()) * 10
            + usize::from(opts.wscale.is_some()) * 4
    } else {
        let tslen = usize::from(opts.timestamps.is_some()) * 12;
        let blocks = opts.sack.len().min((MAX_OPTIONS - tslen - 4) / 8);
        tslen + if blocks == 0 { 0 } else { 4 + 8 * blocks }
    };
    FIXED_LEN + len.next_multiple_of(4)
}

/// Builds a complete IP packet; the SYN option layout is used iff `hdr.flags` has SYN.
pub fn emit_packet(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    hdr: &Header,
    payload: [&[u8]; 2],
) -> Option<usize> {
    emit_packet_parts(out, src, dst, hdr, &payload)
}

pub(crate) fn emit_packet_parts(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    hdr: &Header,
    payload: &[&[u8]],
) -> Option<usize> {
    emit_parts(out, src, dst, hdr, payload, false)
}

/// Like [`emit_packet_parts`] for checksum offload: the payload is copied without being summed, and
/// the checksum field holds the uncomplemented pseudo-header sum over the whole TCP length
/// (`CHECKSUM_PARTIAL`, checksum field at `ip header length + 16`).
pub(crate) fn emit_partial_parts(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    hdr: &Header,
    payload: &[&[u8]],
) -> Option<usize> {
    emit_parts(out, src, dst, hdr, payload, true)
}

/// Writes only the IP and TCP headers. `payload_len` is the total payload extent. Full checksum
/// output sums `parts` in wire order, while partial output needs only the length.
pub(crate) fn emit_header_only(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    hdr: &Header,
    payload_len: usize,
    parts: &[&[u8]],
    partial: bool,
) -> Option<usize> {
    let syn = hdr.flags & SYN != 0;
    let hlen = header_len(&hdr.options, syn);
    let seg_len = hlen.checked_add(payload_len)?;
    let iplen = emit_ip_header(out, src, dst, PROTO_TCP, seg_len)?;
    let header_len = iplen + hlen;
    let head = out.get_mut(iplen..header_len)?;
    write_header(head, hdr, syn);

    let mut ck = Checksum::pseudo(src, dst, PROTO_TCP, seg_len);
    let checksum = if partial {
        ck.fold()
    } else {
        sum_header(&mut ck, hdr, head);
        for part in parts {
            ck.add(part);
        }
        ck.finish()
    };
    head[16..18].copy_from_slice(&checksum.to_be_bytes());
    Some(header_len)
}

fn emit_parts(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    hdr: &Header,
    payload: &[&[u8]],
    partial: bool,
) -> Option<usize> {
    let syn = hdr.flags & SYN != 0;
    let hlen = header_len(&hdr.options, syn);
    let seg_len = payload
        .iter()
        .try_fold(hlen, |len, part| len.checked_add(part.len()))?;
    let iplen = emit_ip_header(out, src, dst, PROTO_TCP, seg_len)?;
    let total = iplen + seg_len;
    let seg = out.get_mut(iplen..total)?;
    let (head, body) = seg.split_at_mut(hlen);
    write_header(head, hdr, syn);

    let mut ck = Checksum::pseudo(src, dst, PROTO_TCP, seg_len);
    let mut offset = 0;
    if partial {
        for part in payload {
            body[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        head[16..18].copy_from_slice(&ck.fold().to_be_bytes());
    } else {
        sum_header(&mut ck, hdr, head);
        for part in payload {
            ck.copy_add(&mut body[offset..offset + part.len()], part);
            offset += part.len();
        }
        head[16..18].copy_from_slice(&ck.finish().to_be_bytes());
    }
    Some(total)
}

/// Invariant words of a run of same-size software TCP segments.
pub(crate) struct DataHeader {
    bytes: [u8; 100],
    ip_len: usize,
    len: usize,
    seed: Option<Checksum>,
}

impl DataHeader {
    pub(crate) fn new(
        src: IpAddr,
        dst: IpAddr,
        header: &Header,
        payload: usize,
        partial: bool,
    ) -> Option<Self> {
        debug_assert_eq!((header.seq, header.flags), (0, ACK));
        let mut bytes = [0; 100];
        let tcp_len = header_len(&header.options, false);
        let ip_len = emit_ip_header(&mut bytes, src, dst, PROTO_TCP, tcp_len + payload)?;
        let len = ip_len + tcp_len;
        let tcp = &mut bytes[ip_len..len];
        write_header(tcp, header, false);
        let mut seed = Checksum::pseudo(src, dst, PROTO_TCP, tcp_len + payload);
        let seed = if partial {
            tcp[16..18].copy_from_slice(&seed.fold().to_be_bytes());
            None
        } else {
            sum_header(&mut seed, header, tcp);
            Some(seed)
        };
        Some(Self {
            bytes,
            ip_len,
            len,
            seed,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn write(&self, out: &mut [u8], seq: u32, push: bool, parts: &[&[u8]]) {
        let (head, mut body) = out.split_at_mut(self.len);
        head.copy_from_slice(&self.bytes[..self.len]);
        let tcp = &mut head[self.ip_len..];
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        if push {
            tcp[13] |= PSH;
        }
        let Some(mut checksum) = self.seed else {
            for &part in parts {
                let (to, rest) = body.split_at_mut(part.len());
                to.copy_from_slice(part);
                body = rest;
            }
            return;
        };
        checksum.add_u32(seq);
        if push {
            checksum.add_u16(u16::from(PSH));
        }
        for &part in parts {
            let (to, rest) = body.split_at_mut(part.len());
            checksum.copy_add(to, part);
            body = rest;
        }
        tcp[16..18].copy_from_slice(&checksum.finish().to_be_bytes());
    }
}

fn sum_header(ck: &mut Checksum, hdr: &Header, head: &[u8]) {
    let offset_flags = ((head.len() as u16 / 4) << 12) | u16::from(hdr.flags);
    let mut sum = u64::from(hdr.src_port)
        + u64::from(hdr.dst_port)
        + u64::from(hdr.seq)
        + u64::from(hdr.ack)
        + u64::from(offset_flags)
        + u64::from(hdr.window)
        + u64::from(hdr.urgent);
    if hdr.flags & SYN == 0 && hdr.options.sack.is_empty() {
        if let Some((val, echo)) = hdr.options.timestamps {
            sum += 0x0101_080a + u64::from(val) + u64::from(echo);
        }
    } else {
        ck.add(&head[FIXED_LEN..]);
    }
    ck.accumulate(sum);
}

fn write_header(head: &mut [u8], hdr: &Header, syn: bool) {
    let hlen = head.len();
    head[0..2].copy_from_slice(&hdr.src_port.to_be_bytes());
    head[2..4].copy_from_slice(&hdr.dst_port.to_be_bytes());
    head[4..8].copy_from_slice(&hdr.seq.to_be_bytes());
    head[8..12].copy_from_slice(&hdr.ack.to_be_bytes());
    head[12] = ((hlen / 4) as u8) << 4;
    head[13] = hdr.flags;
    head[14..16].copy_from_slice(&hdr.window.to_be_bytes());
    head[16..18].copy_from_slice(&[0, 0]);
    head[18..20].copy_from_slice(&hdr.urgent.to_be_bytes());
    let options = &mut head[FIXED_LEN..];
    options.fill(0);
    let olen = write_options(&hdr.options, syn, options);
    debug_assert_eq!(hlen, FIXED_LEN + olen);
}

