#![no_main]
//! MQTT 5 decoder: never panics; a decoded packet re-encodes and decodes to itself.
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use rumqttc::v5::mqttbytes::v5::Packet;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    while let Ok(packet) = Packet::read(&mut buf, None) {
        let mut out = BytesMut::new();
        if packet.write(&mut out, None).is_ok() {
            let encoded = out.clone();
            let again = Packet::read(&mut out, None).unwrap_or_else(|e| {
                panic!(
                    "{packet:?} encodes to {:02x?} which fails to decode: {e:?}",
                    &encoded[..]
                )
            });
            assert_eq!(packet, again);
        }
    }
});
