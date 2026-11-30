#![no_main]
//! MQTT 3.1.1 decoder: never panics; a decoded packet re-encodes and decodes to itself.
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use rumqttc::mqttbytes::v4::Packet;

const MAX: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    while let Ok(packet) = Packet::read(&mut buf, MAX) {
        let mut out = BytesMut::new();
        if packet.write(&mut out, MAX).is_ok() {
            let encoded = out.clone();
            let again = Packet::read(&mut out, MAX).unwrap_or_else(|e| {
                panic!(
                    "{packet:?} encodes to {:02x?} which fails to decode: {e:?}",
                    &encoded[..]
                )
            });
            assert_eq!(packet, again);
        }
    }
});
