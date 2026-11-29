//! Entry points for fuzz targets and benchmarks.
//!
//! Each function drives one encode or decode step over a raw byte slice, so a fuzzer or a
//! benchmark can reach the packet codec without establishing an association first. Gated behind
//! `cfg(fuzzing)` or the `bench` feature; not part of the supported API and not subject to the
//! crate's stability guarantees.
use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use shared::error::Result;
use shared::{TransportMessage, TransportProtocol};

use crate::association::Association;
use crate::{
    ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Event, Payload, ServerConfig,
    TransportConfig,
};

use crate::chunk::Chunk;
use crate::chunk::ErrorCause;
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_cookie_ack::ChunkCookieAck;
use crate::chunk::chunk_cookie_echo::ChunkCookieEcho;
use crate::chunk::chunk_error::ChunkError;
use crate::chunk::chunk_forward_tsn::{ChunkForwardTsn, ChunkForwardTsnStream};
use crate::chunk::chunk_header::ChunkHeader;
use crate::chunk::chunk_heartbeat::ChunkHeartbeat;
use crate::chunk::chunk_heartbeat_ack::ChunkHeartbeatAck;
use crate::chunk::chunk_i_forward_tsn::ChunkIForwardTsn;
use crate::chunk::chunk_init::ChunkInit;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_reconfig::ChunkReconfig;
use crate::chunk::chunk_selective_ack::ChunkSelectiveAck;
use crate::chunk::chunk_shutdown::ChunkShutdown;
use crate::chunk::chunk_shutdown_ack::ChunkShutdownAck;
use crate::chunk::chunk_shutdown_complete::ChunkShutdownComplete;
use crate::packet::{Packet, PartialDecode};
use crate::param::Param;
use crate::param::param_chunk_list::ParamChunkList;
use crate::param::param_forward_tsn_supported::ParamForwardTsnSupported;
use crate::param::param_header::ParamHeader;
use crate::param::param_heartbeat_info::ParamHeartbeatInfo;
use crate::param::param_outgoing_reset_request::ParamOutgoingResetRequest;
use crate::param::param_random::ParamRandom;
use crate::param::param_reconfig_response::ParamReconfigResponse;
use crate::param::param_requested_hmac_algorithm::ParamRequestedHmacAlgorithm;
use crate::param::param_state_cookie::ParamStateCookie;
use crate::param::param_supported_extensions::ParamSupportedExtensions;
use crate::param::param_uknown::ParamUnknown;

fn to_bytes(data: &[u8]) -> Bytes {
    Bytes::copy_from_slice(data)
}

/// Unmarshal `data` as a `packet` and discard the result; only the absence of a panic matters.
/// Unmarshal `data` as a whole SCTP packet (common header, checksum and every chunk).
pub fn packet_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = Packet::unmarshal(&raw)?;
    Ok(())
}

/// Differential/roundtrip helper: unmarshal a raw SCTP packet and marshal it
/// back to the wire. Exposed so fuzzers and benchmarks can exercise the
/// marshalling path (which is otherwise `pub(crate)`).
pub fn packet_marshal(data: &[u8]) -> Result<Vec<u8>> {
    let pkt = Packet::unmarshal(&to_bytes(data))?;
    Ok(pkt.marshal()?.to_vec())
}

/// Build the wire bytes of a representative DATA packet carrying `num_chunks`
/// payload-data chunks of `payload_len` bytes each. Used to seed marshalling
/// micro-benchmarks with a valid (correctly check-summed) packet.
#[doc(hidden)]
pub fn sample_data_packet(payload_len: usize, num_chunks: usize) -> Vec<u8> {
    use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
    use crate::packet::CommonHeader;

    let chunks: Vec<Box<dyn Chunk>> = (0..num_chunks)
        .map(|i| {
            Box::new(ChunkPayloadData {
                beginning_fragment: true,
                ending_fragment: true,
                tsn: i as u32 + 1,
                stream_identifier: 0,
                stream_sequence_number: i as u16,
                payload_type: PayloadProtocolIdentifier::Binary,
                user_data: Bytes::from(vec![0x42u8; payload_len]),
                ..Default::default()
            }) as Box<dyn Chunk>
        })
        .collect();

    let pkt = Packet {
        common_header: CommonHeader {
            source_port: 5000,
            destination_port: 5000,
            verification_tag: 0x1234_5678,
        },
        chunks,
    };
    pkt.marshal().unwrap().to_vec()
}

/// Marshal a fixed, pre-parsed packet `iterations` times into a fresh buffer.
/// Isolated marshalling micro-benchmark surface for `perf`/`poop` (parsing is
/// done once, outside the timed loop).
#[doc(hidden)]
pub fn bench_packet_marshal(data: &[u8], iterations: u64) -> Result<usize> {
    use crate::packet::PACKET_HEADER_SIZE;
    use bytes::BytesMut;

    let pkt = Packet::unmarshal(&to_bytes(data))?;
    let mut last = 0;
    for _ in 0..iterations {
        let mut buf = BytesMut::with_capacity(data.len() + PACKET_HEADER_SIZE);
        last = pkt.marshal_to(&mut buf)?;
        std::hint::black_box(&buf);
    }
    Ok(last)
}

/// Unmarshal `data` as a `packet_partial_decode` and discard the result; only the absence of a panic matters.
pub fn packet_partial_decode_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = PartialDecode::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_header` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_header_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkHeader::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_abort` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_abort_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkAbort::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_cookie_ack` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_cookie_ack_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkCookieAck::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_cookie_echo` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_cookie_echo_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkCookieEcho::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_error` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_error_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkError::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_forward_tsn` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_forward_tsn_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkForwardTsn::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_forward_tsn_stream` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_forward_tsn_stream_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkForwardTsnStream::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_i_forward_tsn` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_i_forward_tsn_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkIForwardTsn::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_heartbeat` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_heartbeat_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkHeartbeat::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_heartbeat_ack` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_heartbeat_ack_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkHeartbeatAck::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_init` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_init_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkInit::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_payload_data` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_payload_data_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkPayloadData::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_reconfig` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_reconfig_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkReconfig::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_selective_ack` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_selective_ack_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkSelectiveAck::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_shutdown` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_shutdown_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkShutdown::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_shutdown_ack` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_shutdown_ack_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkShutdownAck::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_chunk_shutdown_complete` and discard the result; only the absence of a panic matters.
pub fn chunk_chunk_shutdown_complete_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ChunkShutdownComplete::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `chunk_error_cause` and discard the result; only the absence of a panic matters.
pub fn chunk_error_cause_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ErrorCause::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_header` and discard the result; only the absence of a panic matters.
pub fn param_param_header_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamHeader::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_forward_tsn_supported` and discard the result; only the absence of a panic matters.
pub fn param_param_forward_tsn_supported_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamForwardTsnSupported::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_supported_extensions` and discard the result; only the absence of a panic matters.
pub fn param_param_supported_extensions_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamSupportedExtensions::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_random` and discard the result; only the absence of a panic matters.
pub fn param_param_random_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamRandom::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_requested_hmac_algorithm` and discard the result; only the absence of a panic matters.
pub fn param_param_requested_hmac_algorithm_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamRequestedHmacAlgorithm::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_chunk_list` and discard the result; only the absence of a panic matters.
pub fn param_param_chunk_list_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamChunkList::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_state_cookie` and discard the result; only the absence of a panic matters.
pub fn param_param_state_cookie_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamStateCookie::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_heartbeat_info` and discard the result; only the absence of a panic matters.
pub fn param_param_heartbeat_info_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamHeartbeatInfo::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_outgoing_reset_request` and discard the result; only the absence of a panic matters.
pub fn param_param_outgoing_reset_request_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamOutgoingResetRequest::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_reconfig_response` and discard the result; only the absence of a panic matters.
pub fn param_param_reconfig_response_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamReconfigResponse::unmarshal(&raw)?;
    Ok(())
}

/// Unmarshal `data` as a `param_param_unknown` and discard the result; only the absence of a panic matters.
pub fn param_param_unknown_unmarshal(data: &[u8]) -> Result<()> {
    let raw = to_bytes(data);
    let _ = ParamUnknown::unmarshal(&raw)?;
    Ok(())
}

/// Carry every datagram `from` has queued to `to`; returns whether anything moved.
fn deliver(
    from: &mut Association,
    to: &mut Association,
    to_endpoint: &mut Endpoint,
    from_addr: SocketAddr,
    now: Instant,
) -> bool {
    let mut moved = false;
    while let Some(TransportMessage {
        message: Payload::RawEncode(datagrams),
        ..
    }) = from.poll_transmit(now)
    {
        for datagram in datagrams {
            moved = true;
            if let Some((_, DatagramEvent::AssociationEvent(event))) =
                to_endpoint.handle(now, from_addr, None, datagram)
            {
                to.handle_event(event);
            }
        }
    }
    moved
}

/// Establish a client and a server association over in-memory datagrams, then feed `data` to the
/// server as a sequence of datagrams and let it answer.
///
/// `data` is split into datagrams by a two-byte big-endian length prefix before each one, and
/// the checksum field of every datagram is zeroed so the packet reaches the association (the
/// server accepts zero checksums). After the datagrams, the clock is advanced past the
/// retransmission and heartbeat timers and the server's queues are drained, so timer paths run
/// on whatever state the input left behind.
///
/// `now` is the clock's start: the crate never reads the time itself (it is sans-I/O), so the
/// caller passes it.
pub fn association_server_datagrams(data: &[u8], now: Instant) {
    let server_addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5000);
    let client_addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5001);
    let endpoint_config = Arc::new(EndpointConfig::default());
    let transport = TransportConfig::default().with_enable_zero_checksum(true);
    let mut server_endpoint = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Arc::clone(&endpoint_config),
        Some(Arc::new(ServerConfig::new(transport.clone()))),
    );
    let mut client_endpoint =
        Endpoint::new(client_addr, TransportProtocol::UDP, endpoint_config, None);

    let Ok((_, mut client)) =
        client_endpoint.connect(now, ClientConfig::new(transport), server_addr)
    else {
        return;
    };

    // The server's association appears when its endpoint sees the first INIT.
    let mut server: Option<Association> = None;
    for _ in 0..16 {
        let mut moved = false;
        while let Some(TransportMessage {
            message: Payload::RawEncode(datagrams),
            ..
        }) = client.poll_transmit(now)
        {
            for datagram in datagrams {
                moved = true;
                match server_endpoint.handle(now, client_addr, None, datagram) {
                    Some((_, DatagramEvent::NewAssociation(a))) => server = Some(a),
                    Some((_, DatagramEvent::AssociationEvent(e))) => {
                        if let Some(a) = server.as_mut() {
                            a.handle_event(e);
                        }
                    }
                    None => {}
                }
            }
        }
        if let Some(server) = server.as_mut() {
            moved |= deliver(server, &mut client, &mut client_endpoint, server_addr, now);
        }
        if !moved {
            break;
        }
    }
    let Some(mut server) = server else {
        return;
    };
    while let Some(event) = client.poll() {
        debug_assert!(matches!(event, Event::Connected));
    }

    let mut rest = data;
    let mut datagrams = VecDeque::new();
    while rest.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let len = len.min(rest.len() - 2);
        let mut datagram = rest[2..2 + len].to_vec();
        rest = &rest[2 + len..];
        if datagram.len() >= 12 {
            datagram[8..12].fill(0);
        }
        datagrams.push_back(Bytes::from(datagram));
    }
    for datagram in datagrams {
        if let Some((_, DatagramEvent::AssociationEvent(event))) =
            server_endpoint.handle(now, client_addr, None, datagram)
        {
            server.handle_event(event);
        }
        while server.poll_transmit(now).is_some() {}
        while server.poll().is_some() {}
    }

    for step in 1..=8u32 {
        server.handle_timeout(now + Duration::from_secs(u64::from(step) * 5));
        while server.poll_transmit(now).is_some() {}
        while server.poll_endpoint_event().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_association_server_datagrams_survives_garbage() {
        // An INIT-shaped, a SACK-shaped and a truncated datagram, each behind its length prefix.
        let mut input = Vec::new();
        for datagram in [
            &[0u8; 13][..],
            &[0x13, 0x88, 0x13, 0x89, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 16][..],
            &[1, 2][..],
        ] {
            input.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
            input.extend_from_slice(datagram);
        }
        association_server_datagrams(&input, Instant::now());
    }

    #[test]
    fn test_sample_data_packet_roundtrips() {
        // sample_data_packet builds a valid, check-summed packet; packet_marshal
        // unmarshals then re-marshals it, so the bytes must round-trip exactly.
        let pkt = sample_data_packet(1200, 2);
        assert_eq!(packet_marshal(&pkt).unwrap(), pkt);
        // exercise the perf-harness entry point as well.
        assert!(bench_packet_marshal(&pkt, 3).is_ok());
    }
}
