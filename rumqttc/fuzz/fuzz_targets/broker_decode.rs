#![no_main]
//! rumqttd's decoders see untrusted client bytes first. They must never panic, and a
//! decoded packet must re-encode to bytes that decode to the same packet.
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use rumqttd::protocol::{v4::V4, v5::V5, Protocol};

const MAX: usize = 1 << 20;

fn check<P: Protocol>(mut proto: P, data: &[u8]) {
    let mut buf = BytesMut::from(data);
    while let Ok(packet) = proto.read_mut(&mut buf, MAX) {
        let mut out = BytesMut::new();
        if proto.write(packet.clone(), &mut out).is_ok() {
            let encoded = out.clone();
            let again = proto.read_mut(&mut out, MAX).unwrap_or_else(|e| {
                panic!(
                    "{packet:?} encodes to {:02x?} which fails to decode: {e:?}",
                    &encoded[..]
                )
            });
            assert_eq!(packet, again);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // First byte selects the protocol version so the corpus covers both.
    match data.split_first() {
        Some((v, rest)) if v & 1 == 0 => check(V4, rest),
        Some((_, rest)) => check(V5, rest),
        None => {}
    }
});
