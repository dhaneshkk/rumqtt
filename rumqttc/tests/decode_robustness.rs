//! Stable-toolchain robustness checks that mirror the cargo-fuzz targets in `rumqttc/fuzz`.
//!
//! Properties, for any input bytes / strings:
//!   1. decoding never panics (v4 and v5),
//!   2. a decoded packet re-encodes, and decoding that encoding yields the same packet,
//!   3. topic helpers never panic.
//!
//! Inputs come from a deterministic xorshift generator: random bytes plus mutations of
//! valid encodings, so failures are reproducible from the printed case number.

use bytes::BytesMut;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn mutate(rng: &mut XorShift, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(4) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            2 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, rng.next() as u8);
            }
            _ if !v.is_empty() => {
                let i = rng.below(v.len());
                v.remove(i);
            }
            _ => {}
        }
    }
    v
}

fn v4_seeds() -> Vec<Vec<u8>> {
    use rumqttc::mqttbytes::v4::*;
    use rumqttc::mqttbytes::QoS;
    let mut publish = Publish::new("a/b", QoS::ExactlyOnce, vec![1, 2, 3]);
    publish.pkid = 7;
    let mut connect = Connect::new("client");
    connect.set_login("user", "pass");
    let packets = vec![
        Packet::Connect(connect),
        Packet::ConnAck(ConnAck::new(ConnectReturnCode::Success, true)),
        Packet::Publish(publish),
        Packet::PubAck(PubAck::new(7)),
        Packet::PubRec(PubRec::new(7)),
        Packet::PubRel(PubRel::new(7)),
        Packet::PubComp(PubComp::new(7)),
        Packet::Subscribe(Subscribe::new("a/+/c", QoS::AtLeastOnce)),
        Packet::SubAck(SubAck::new(
            3,
            vec![SubscribeReasonCode::Success(QoS::AtMostOnce)],
        )),
        Packet::Unsubscribe(Unsubscribe::new("a/#")),
        Packet::UnsubAck(UnsubAck::new(4)),
        Packet::PingReq,
        Packet::PingResp,
        Packet::Disconnect,
    ];
    packets
        .into_iter()
        .map(|p| {
            let mut b = BytesMut::new();
            p.write(&mut b, 1 << 20).unwrap();
            b.to_vec()
        })
        .collect()
}

fn v5_seeds() -> Vec<Vec<u8>> {
    use rumqttc::v5::mqttbytes::v5::*;
    use rumqttc::v5::mqttbytes::QoS;
    let mut publish = Publish::new("a/b", QoS::AtLeastOnce, vec![9; 5], None);
    publish.pkid = 3;
    let packets = vec![
        Packet::Publish(publish),
        Packet::PubAck(PubAck::new(3, None)),
        Packet::PubRec(PubRec::new(3, None)),
        Packet::Subscribe(Subscribe::new(Filter::new("x/#", QoS::ExactlyOnce), None)),
        Packet::Unsubscribe(Unsubscribe::new("x/#", None)),
        Packet::PingReq(PingReq),
        Packet::Disconnect(Disconnect::new(DisconnectReasonCode::NormalDisconnection)),
        Packet::Auth(Auth {
            code: AuthReasonCode::Continue,
            properties: Some(AuthProperties {
                method: Some("m".into()),
                data: Some(bytes::Bytes::from_static(b"d")),
                reason: Some("r".into()),
                user_properties: vec![("k".into(), "v".into())],
            }),
        }),
    ];
    packets
        .into_iter()
        .map(|p| {
            let mut b = BytesMut::new();
            p.write(&mut b, None).unwrap();
            b.to_vec()
        })
        .collect()
}

fn inputs(seed: u64, seeds: &[Vec<u8>], count: usize) -> impl Iterator<Item = Vec<u8>> + '_ {
    let mut rng = XorShift(seed);
    (0..count).map(move |i| {
        if i % 3 == 0 {
            let len = rng.below(64);
            rng.bytes(len)
        } else {
            let s = &seeds[rng.below(seeds.len())];
            mutate(&mut rng, s)
        }
    })
}

fn check<F: FnMut(&[u8])>(name: &str, data: Vec<Vec<u8>>, mut f: F) {
    for (case, input) in data.into_iter().enumerate() {
        let r = catch_unwind(AssertUnwindSafe(|| f(&input)));
        if r.is_err() {
            panic!("{name}: case {case} panicked on input {input:02x?}");
        }
    }
}

#[test]
fn v4_decode_never_panics_and_roundtrips() {
    use rumqttc::mqttbytes::v4::Packet;
    let seeds = v4_seeds();
    let data: Vec<_> = inputs(0x9E37_79B9_7F4A_7C15, &seeds, 50_000).collect();
    check("v4", data, |input| {
        let mut buf = BytesMut::from(input);
        if let Ok(packet) = Packet::read(&mut buf, 1 << 20) {
            let mut out = BytesMut::new();
            if packet.write(&mut out, 1 << 20).is_ok() {
                let again = Packet::read(&mut out, 1 << 20).expect("re-decode of own encoding");
                assert_eq!(packet, again);
            }
        }
    });
}

#[test]
fn v5_decode_never_panics_and_roundtrips() {
    use rumqttc::v5::mqttbytes::v5::Packet;
    let seeds = v5_seeds();
    let data: Vec<_> = inputs(0xD1B5_4A32_D192_ED03, &seeds, 50_000).collect();
    check("v5", data, |input| {
        let mut buf = BytesMut::from(input);
        if let Ok(packet) = Packet::read(&mut buf, None) {
            let mut out = BytesMut::new();
            if packet.write(&mut out, None).is_ok() {
                let again = Packet::read(&mut out, None).expect("re-decode of own encoding");
                assert_eq!(packet, again);
            }
        }
    });
}

#[test]
fn topic_helpers_never_panic() {
    let alphabet = ["a", "/", "+", "#", "$", "é", "€", "\u{0}", "𝄞", ""];
    let mut rng = XorShift(0xA076_1D64_78BD_642F);
    let mut gen = || {
        let n = rng.below(8);
        (0..n)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect::<String>()
    };
    for _ in 0..20_000 {
        let (t, f) = (gen(), gen());
        let r = catch_unwind(|| {
            let _ = rumqttc::mqttbytes::valid_topic(&t);
            let _ = rumqttc::mqttbytes::valid_filter(&f);
            let _ = rumqttc::mqttbytes::matches(&t, &f);
            let _ = rumqttc::v5::mqttbytes::valid_topic(&t);
            let _ = rumqttc::v5::mqttbytes::valid_filter(&f);
            let _ = rumqttc::v5::mqttbytes::matches(&t, &f);
        });
        assert!(
            r.is_ok(),
            "topic helpers panicked on topic={t:?} filter={f:?}"
        );
    }
}
