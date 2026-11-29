#![no_main]
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use rtc_dtls::config::{ConfigBuilder, HandshakeConfig};
use rtc_dtls::crypto::Certificate;
use rtc_dtls::endpoint::Endpoint;
use shared::TransportProtocol;

fn server_config() -> Arc<HandshakeConfig> {
    static CONFIG: OnceLock<Arc<HandshakeConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = rtc_crypto::default_provider().expect("a built-in provider is enabled");
            let certificate =
                Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
                    .expect("a self-signed certificate");
            Arc::new(
                ConfigBuilder::default()
                    .with_crypto_provider(provider)
                    .with_insecure_skip_verify(true)
                    .with_certificates(vec![certificate])
                    .with_psk(Some(Arc::new(|_| Ok(vec![0xab, 0xcd, 0xef]))))
                    .build(false, None)
                    .expect("a server configuration"),
            )
        })
        .clone()
}

// A server endpoint is fed the input as client datagrams, each behind a two-byte big-endian
// length prefix, from one remote address, with timers fired in between. The corpus seeds hold
// a genuine client flight, so mutations reach past the record layer into the handshake.
fuzz_target!(|data: &[u8]| {
    let local: SocketAddr = "[::1]:5684".parse().unwrap();
    let remote: SocketAddr = "[::1]:49152".parse().unwrap();
    let mut endpoint = Endpoint::new(local, TransportProtocol::UDP, Some(server_config()));
    let mut now = Instant::now();

    let mut rest = data;
    while rest.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let len = len.min(rest.len() - 2);
        let datagram = BytesMut::from(&rest[2..2 + len]);
        rest = &rest[2 + len..];

        let _ = endpoint.read(now, remote, None, datagram);
        while endpoint.poll_transmit().is_some() {}
        now += Duration::from_millis(700);
        let _ = endpoint.handle_timeout(remote, now);
        while endpoint.poll_transmit().is_some() {}
    }
});
