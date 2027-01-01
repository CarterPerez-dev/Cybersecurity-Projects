// ©AngelaMos | 2026
// decode.rs

use std::net::{IpAddr, SocketAddr};

use etherparse::{EtherType, LaxNetSlice, LaxSlicedPacket, TransportSlice};
use smallvec::SmallVec;

use crate::ja4t::TcpFingerprintInput;

/// LINKTYPE registry numbers this decoder understands.
///
/// The values come from the tcpdump link layer header type registry. They are
/// redeclared here as plain constants because pcap file readers and live
/// captures both report them as bare integers, and the decoder is the single
/// place that interprets them.
///
/// Files carry LINKTYPE numbers and live captures carry DLT numbers. The two
/// agree on everything here except raw IP, the link type of VPN and tunnel
/// interfaces, which libpcap calls 12 on Linux and macOS and 101 in a file.
pub mod link_type {
    pub const NULL: i32 = 0;
    pub const ETHERNET: i32 = 1;
    pub const DLT_RAW: i32 = 12;
    pub const RAW: i32 = 101;
    pub const LOOP: i32 = 108;
    pub const LINUX_SLL: i32 = 113;
    pub const IPV4: i32 = 228;
    pub const IPV6: i32 = 229;
    pub const LINUX_SLL2: i32 = 276;
}

/// The BSD null and loopback link headers are four bytes of address family.
const NULL_HEADER_LEN: usize = 4;

/// The Linux cooked capture header is sixteen bytes with the protocol in the
/// last two.
const SLL_HEADER_LEN: usize = 16;
const SLL_PROTOCOL_OFFSET: usize = 14;

/// The Linux cooked capture v2 header is twenty bytes with the protocol in the
/// first two.
const SLL2_HEADER_LEN: usize = 20;
const SLL2_PROTOCOL_OFFSET: usize = 0;

/// The TCP kind numbers the JA4T walk extracts values from.
const TCP_OPT_END: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_WSCALE: u8 = 3;
const TCP_OPT_MSS_LEN: u8 = 4;
const TCP_OPT_WSCALE_LEN: u8 = 3;

/// The TCP flag bits, exactly as byte thirteen of the header carries them.
///
/// Keeping the flags as the wire bitfield instead of a fistful of bools means
/// the struct mirrors the protocol and reads the byte the packet already
/// holds, rather than rebuilding it from a handful of accessor calls. Adding
/// a flag later is then a constant, not a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags(u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const ACK: u8 = 0x10;

    /// The offset of the flags byte within a TCP header.
    const FLAGS_BYTE: usize = 13;

    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Reads the flags byte from a TCP header slice.
    ///
    /// A missing byte cannot happen for a slice the decoder hands in, since
    /// the transport layer is only present when a full header parsed, but the
    /// bounds checked read keeps this honest under direct unit testing.
    #[must_use]
    fn from_header(header: &[u8]) -> Self {
        Self(header.get(Self::FLAGS_BYTE).copied().unwrap_or(0))
    }

    #[must_use]
    pub const fn syn(self) -> bool {
        self.0 & Self::SYN != 0
    }

    #[must_use]
    pub const fn ack(self) -> bool {
        self.0 & Self::ACK != 0
    }

    #[must_use]
    pub const fn fin(self) -> bool {
        self.0 & Self::FIN != 0
    }

    #[must_use]
    pub const fn rst(self) -> bool {
        self.0 & Self::RST != 0
    }
}

/// The TCP level facts about one decoded segment.
#[derive(Debug, Clone, Copy)]
pub struct TcpMeta {
    pub seq: u32,
    /// Everything before this has reached the sender of the segment, if its ACK
    /// flag is set.
    pub ack: u32,
    pub flags: TcpFlags,
    pub window_size: u16,
}

/// One TCP segment decoded out of a captured frame.
///
/// Addresses are directional: `src` sent this segment to `dst`. The JA4T
/// input is walked eagerly, but only for SYN packets, because those are the
/// only packets whose options JA4T reads and the walk needs the option bytes
/// that do not outlive the decode.
#[derive(Debug)]
pub struct DecodedSegment<'pkt> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub tcp: TcpMeta,
    pub syn_fingerprint: Option<TcpFingerprintInput>,
    pub payload: &'pkt [u8],
    /// True when the capture kept only the start of the segment, as it does
    /// for every long packet when it was taken with a snap length.
    pub clipped: bool,
}

/// One UDP datagram decoded out of a captured frame.
///
/// Addresses are directional like a TCP segment's. The payload is the UDP
/// data, which the pipeline hands to the QUIC layer; a datagram that turns
/// out not to be QUIC is simply ignored there, since UDP carries far more
/// than QUIC and the fingerprinter only reads the handshake it understands.
#[derive(Debug)]
pub struct DecodedDatagram<'pkt> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'pkt [u8],
}

/// One transport payload decoded out of a captured frame.
///
/// The decoder surfaces the two transports the pipeline fingerprints: TCP,
/// which carries TLS and HTTP, and UDP, which carries QUIC. Everything else
/// is a [`Skip`].
#[derive(Debug)]
pub enum Decoded<'pkt> {
    Tcp(DecodedSegment<'pkt>),
    Udp(DecodedDatagram<'pkt>),
}

/// Why a frame produced no transport payload. The distinction only feeds
/// counters, but the counters are how an operator learns what a capture was
/// made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    UnsupportedLinkType,
    NotIp,
    NotTransport,
    Malformed,
}

/// Decodes a captured frame down to its transport payload, if it has one the
/// pipeline fingerprints.
///
/// VLAN tags, including stacked QinQ, are stepped over by etherparse. Frames
/// the decoder does not understand are skipped with a reason rather than
/// failing the capture: a fingerprinting pipeline must shrug off the GRE
/// tunnel, the ARP chatter, and the malformed frame that share every real
/// network with the TLS and QUIC it cares about.
///
/// A packet longer than what was captured of it is still decoded. What is left
/// of a TCP segment goes into its stream, where the missing rest shows up as a
/// handshake that never completes, so a clipped capture reports misses instead
/// of silence. A clipped datagram is skipped, because an Initial cannot be
/// opened without the authentication tag at its end.
pub fn decode_frame(link: i32, data: &[u8]) -> Result<Decoded<'_>, Skip> {
    let sliced = match link {
        link_type::ETHERNET => LaxSlicedPacket::from_ethernet(data).map_err(|_| Skip::Malformed)?,
        link_type::LINUX_SLL => slice_cooked(data, SLL_PROTOCOL_OFFSET, SLL_HEADER_LEN)?,
        link_type::LINUX_SLL2 => slice_cooked(data, SLL2_PROTOCOL_OFFSET, SLL2_HEADER_LEN)?,
        link_type::RAW | link_type::DLT_RAW | link_type::IPV4 | link_type::IPV6 => slice_ip(data)?,
        link_type::NULL | link_type::LOOP => {
            slice_ip(data.get(NULL_HEADER_LEN..).ok_or(Skip::Malformed)?)?
        }
        _ => return Err(Skip::UnsupportedLinkType),
    };
    let damaged = sliced.stop_err.is_some();

    let (src_ip, dst_ip, clipped): (IpAddr, IpAddr, bool) = match &sliced.net {
        Some(LaxNetSlice::Ipv4(v4)) => (
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
            v4.payload().incomplete,
        ),
        Some(LaxNetSlice::Ipv6(v6)) => (
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
            v6.payload().incomplete,
        ),
        None if damaged => return Err(Skip::Malformed),
        Some(LaxNetSlice::Arp(_)) | None => return Err(Skip::NotIp),
    };

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let flags = TcpFlags::from_header(tcp.slice());
            let syn_fingerprint = flags
                .syn()
                .then(|| tcp_fingerprint_input(tcp.window_size(), tcp.options()));

            Ok(Decoded::Tcp(DecodedSegment {
                src: SocketAddr::new(src_ip, tcp.source_port()),
                dst: SocketAddr::new(dst_ip, tcp.destination_port()),
                tcp: TcpMeta {
                    seq: tcp.sequence_number(),
                    ack: tcp.acknowledgment_number(),
                    flags,
                    window_size: tcp.window_size(),
                },
                syn_fingerprint,
                payload: tcp.payload(),
                clipped,
            }))
        }
        Some(TransportSlice::Udp(udp)) if !clipped => Ok(Decoded::Udp(DecodedDatagram {
            src: SocketAddr::new(src_ip, udp.source_port()),
            dst: SocketAddr::new(dst_ip, udp.destination_port()),
            payload: udp.payload(),
        })),
        Some(TransportSlice::Udp(_)) => Err(Skip::Malformed),
        None if damaged => Err(Skip::Malformed),
        _ => Err(Skip::NotTransport),
    }
}

fn slice_ip(packet: &[u8]) -> Result<LaxSlicedPacket<'_>, Skip> {
    LaxSlicedPacket::from_ip(packet).map_err(|_| Skip::Malformed)
}

/// Slices a Linux cooked frame by its protocol field alone.
///
/// The ARP hardware type in the same header only names the device the frame
/// came from. Loopback, PPP, WireGuard, and tunnel devices each have their own,
/// and all of them carry plain IP.
fn slice_cooked(
    data: &[u8],
    protocol_offset: usize,
    header_len: usize,
) -> Result<LaxSlicedPacket<'_>, Skip> {
    let packet = data.get(header_len..).ok_or(Skip::Malformed)?;
    let protocol = data
        .get(protocol_offset..)
        .and_then(|rest| rest.first_chunk::<2>())
        .ok_or(Skip::Malformed)?;
    let ether_type = EtherType(u16::from_be_bytes(*protocol));
    Ok(LaxSlicedPacket::from_ether_type(ether_type, packet))
}

/// Walks raw TCP options into the JA4T input.
///
/// JA4T records every option kind in order, including each NOP and each
/// trailing end of list byte, because the padding pattern is part of how an
/// operating system's stack writes a SYN. The walk is deliberately tolerant:
/// a truncated or nonsense length byte ends the walk after recording the kind
/// it was found on, so a hostile SYN cannot push the parser out of bounds.
pub fn tcp_fingerprint_input(window_size: u16, options: &[u8]) -> TcpFingerprintInput {
    let mut kinds: SmallVec<[u8; 8]> = SmallVec::new();
    let mut mss = None;
    let mut window_scale = None;

    let mut i = 0;
    while i < options.len() {
        let kind = options[i];
        kinds.push(kind);
        if kind == TCP_OPT_END || kind == TCP_OPT_NOP {
            i += 1;
            continue;
        }
        let Some(&len) = options.get(i + 1) else {
            break;
        };
        if len < 2 {
            break;
        }
        let Some(body) = options.get(i + 2..i + usize::from(len)) else {
            break;
        };
        if kind == TCP_OPT_MSS && len == TCP_OPT_MSS_LEN {
            mss = body.first_chunk().map(|value| u16::from_be_bytes(*value));
        }
        if kind == TCP_OPT_WSCALE && len == TCP_OPT_WSCALE_LEN {
            window_scale = body.first().copied();
        }
        i += usize::from(len);
    }

    TcpFingerprintInput {
        window_size,
        option_kinds: kinds,
        mss,
        window_scale,
    }
}

#[cfg(test)]
mod tests {
    use super::{Decoded, Skip, TcpFlags, decode_frame, link_type, tcp_fingerprint_input};
    use crate::ja4t::ja4t;
    use etherparse::PacketBuilder;

    fn tcp_segment(link: i32, data: &[u8]) -> super::DecodedSegment<'_> {
        match decode_frame(link, data) {
            Ok(Decoded::Tcp(seg)) => seg,
            other => panic!("expected a TCP segment, got {other:?}"),
        }
    }

    fn tcp_frame(payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(40000, 443, 1000, 64240);
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    #[test]
    fn flags_byte_decodes_to_the_right_bits() {
        let syn = TcpFlags::from_header(&[0u8; 14]);
        assert!(!syn.syn());

        let mut header = [0u8; 20];
        header[13] = TcpFlags::SYN | TcpFlags::ACK;
        let flags = TcpFlags::from_header(&header);
        assert!(flags.syn() && flags.ack());
        assert!(!flags.fin() && !flags.rst());

        assert!(!TcpFlags::from_header(&[]).syn());
    }

    #[test]
    fn decodes_an_ethernet_tcp_frame() {
        let frame = tcp_frame(b"hello");
        let seg = tcp_segment(link_type::ETHERNET, &frame);
        assert_eq!(seg.src.to_string(), "10.0.0.1:40000");
        assert_eq!(seg.dst.to_string(), "10.0.0.2:443");
        assert_eq!(seg.tcp.seq, 1000);
        assert_eq!(seg.payload, b"hello");
    }

    #[test]
    fn decodes_a_vlan_tagged_frame() {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .single_vlan(etherparse::VlanId::try_new(7).unwrap())
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(40000, 443, 1, 64240);
        let mut frame = Vec::with_capacity(builder.size(0));
        builder.write(&mut frame, &[]).unwrap();

        let seg = tcp_segment(link_type::ETHERNET, &frame);
        assert_eq!(seg.dst.port(), 443);
    }

    #[test]
    fn decodes_a_udp_datagram() {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(50000, 443);
        let mut udp = Vec::with_capacity(builder.size(4));
        builder.write(&mut udp, &[0xde, 0xad, 0xbe, 0xef]).unwrap();

        let Ok(Decoded::Udp(datagram)) = decode_frame(link_type::ETHERNET, &udp) else {
            panic!("expected a UDP datagram");
        };
        assert_eq!(datagram.src.to_string(), "10.0.0.1:50000");
        assert_eq!(datagram.dst.port(), 443);
        assert_eq!(datagram.payload, &[0xde, 0xad, 0xbe, 0xef]);
    }

    fn ip_packet() -> Vec<u8> {
        let builder =
            PacketBuilder::ipv4([10, 8, 0, 2], [203, 0, 113, 9], 64).tcp(40002, 443, 1, 64240);
        let mut out = Vec::with_capacity(builder.size(5));
        builder.write(&mut out, b"hello").unwrap();
        out
    }

    #[test]
    fn decodes_raw_ip_under_the_file_number_and_the_live_one() {
        let packet = ip_packet();
        for link in [link_type::RAW, link_type::DLT_RAW] {
            assert_eq!(tcp_segment(link, &packet).payload, b"hello", "link {link}");
        }
    }

    /// The hardware types are Linux ARPHRD values. Interface `any` stamps each
    /// frame with the one of the device it came from.
    #[test]
    fn decodes_cooked_frames_from_every_kind_of_device() {
        const IPV4: [u8; 2] = [0x08, 0x00];
        for (hardware, device) in [
            (1u16, "ethernet"),
            (512, "ppp"),
            (519, "raw ip"),
            (768, "ipip tunnel"),
            (772, "loopback"),
            (776, "sit tunnel"),
            (778, "gre tunnel"),
            (0xfffe, "wireguard and tun"),
        ] {
            let mut sll = vec![0, 0];
            sll.extend_from_slice(&hardware.to_be_bytes());
            sll.extend_from_slice(&[0, 6, 2, 2, 2, 2, 2, 2, 0, 0]);
            sll.extend_from_slice(&IPV4);
            sll.extend_from_slice(&ip_packet());
            let segment = tcp_segment(link_type::LINUX_SLL, &sll);
            assert_eq!(segment.payload, b"hello", "{device}");

            let mut sll2 = IPV4.to_vec();
            sll2.extend_from_slice(&[0, 0, 0, 0, 0, 2]);
            sll2.extend_from_slice(&hardware.to_be_bytes());
            sll2.extend_from_slice(&[0, 6, 2, 2, 2, 2, 2, 2, 0, 0]);
            sll2.extend_from_slice(&ip_packet());
            let segment = tcp_segment(link_type::LINUX_SLL2, &sll2);
            assert_eq!(segment.payload, b"hello", "{device}, version 2");
        }
        for link in [link_type::LINUX_SLL, link_type::LINUX_SLL2] {
            assert!(matches!(decode_frame(link, &[0; 10]), Err(Skip::Malformed)));
        }
    }

    #[test]
    fn a_segment_the_capture_cut_short_keeps_what_was_captured() {
        let whole = tcp_frame(b"hello world");
        assert!(!tcp_segment(link_type::ETHERNET, &whole).clipped);

        let cut = tcp_segment(link_type::ETHERNET, &whole[..whole.len() - 6]);
        assert!(cut.clipped);
        assert_eq!(cut.payload, b"hello");
        assert_eq!(cut.tcp.seq, 1000);
    }

    #[test]
    fn a_datagram_the_capture_cut_short_is_skipped() {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(50000, 443);
        let mut udp = Vec::with_capacity(builder.size(100));
        builder.write(&mut udp, &[0; 100]).unwrap();
        assert!(matches!(
            decode_frame(link_type::ETHERNET, &udp[..udp.len() - 1]),
            Err(Skip::Malformed)
        ));
    }

    #[test]
    fn a_frame_cut_inside_its_headers_is_malformed() {
        let frame = tcp_frame(&[]);
        for kept in [10, 20, 40, frame.len() - 1] {
            assert!(
                matches!(
                    decode_frame(link_type::ETHERNET, &frame[..kept]),
                    Err(Skip::Malformed)
                ),
                "{kept} bytes kept"
            );
        }
    }

    #[test]
    fn padding_after_a_short_packet_is_not_payload() {
        let mut frame = tcp_frame(b"hi");
        frame.resize(60, 0);
        let segment = tcp_segment(link_type::ETHERNET, &frame);
        assert_eq!(segment.payload, b"hi");
        assert!(!segment.clipped);
    }

    #[test]
    fn non_transport_and_garbage_are_skips_not_panics() {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .icmpv4_echo_request(1, 1);
        let mut icmp = Vec::with_capacity(builder.size(0));
        builder.write(&mut icmp, &[]).unwrap();

        assert!(matches!(
            decode_frame(link_type::ETHERNET, &icmp),
            Err(Skip::NotTransport)
        ));
        assert!(matches!(
            decode_frame(link_type::ETHERNET, &[0x01, 0x02]),
            Err(Skip::Malformed)
        ));
        assert!(matches!(
            decode_frame(147, &icmp),
            Err(Skip::UnsupportedLinkType)
        ));
    }

    #[test]
    fn ja4t_walk_reproduces_the_windows_default_vector() {
        let options = [
            0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02,
        ];
        let input = tcp_fingerprint_input(64240, &options);
        assert_eq!(ja4t(&input), "64240_2-1-3-1-1-4_1460_8");
    }

    #[test]
    fn ja4t_walk_counts_trailing_end_of_list_padding() {
        let options = [
            0x02, 0x04, 0x05, 0x42, 0x01, 0x03, 0x03, 0x06, 0x01, 0x01, 0x08, 0x0a, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x02, 0x00, 0x00,
        ];
        let input = tcp_fingerprint_input(65535, &options);
        assert_eq!(ja4t(&input), "65535_2-1-3-1-1-8-4-0-0_1346_6");
    }

    #[test]
    fn ja4t_walk_survives_truncated_options() {
        let input = tcp_fingerprint_input(1024, &[0x02, 0x04, 0x05]);
        assert_eq!(input.option_kinds.as_slice(), &[0x02]);
        assert_eq!(input.mss, None);

        let zero_len = tcp_fingerprint_input(1024, &[0x05, 0x00, 0x02]);
        assert_eq!(zero_len.option_kinds.as_slice(), &[0x05]);
    }
}
