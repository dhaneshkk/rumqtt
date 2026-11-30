//! Interop against real third-party brokers (EMQX, HiveMQ CE, …).
//!
//! Skipped unless `INTEROP_BROKER` is set (CI starts the brokers in Docker):
//!   INTEROP_BROKER=emqx  INTEROP_HOST=127.0.0.1 INTEROP_PORT=1883
//!   INTEROP_SCRAM_PORT=1884 INTEROP_SCRAM_USER=… INTEROP_SCRAM_PASSWORD=…  (EMQX only)
//!
//! Each test exercises something the broker's *encoder* produces that our decoder must
//! read, or something our encoder produces that the broker must accept:
//!   * QoS 0/1/2 round trips (v4 and v5), MQTT 5 user properties
//!   * Subscription Identifiers on delivered PUBLISH (decoder bug fixed in #5)
//!   * DISCONNECT 0x8E Session taken over (reason-only DISCONNECT decoding)
//!   * manual acks given out of order + a reason-code rejection; the broker must accept
//!     them and must not redeliver after a session resume
//!   * MQTT 5 enhanced authentication with SCRAM-SHA-256 (EMQX)

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{timeout, Instant};

fn broker() -> Option<String> {
    std::env::var("INTEROP_BROKER")
        .ok()
        .filter(|s| !s.is_empty())
}

fn host() -> String {
    std::env::var("INTEROP_HOST").unwrap_or_else(|_| "127.0.0.1".into())
}

fn port() -> u16 {
    std::env::var("INTEROP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(1883)
}

/// Unique per test run so parallel tests and retained state never collide.
fn uniq(tag: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("rumqtt-interop/{tag}/{n}")
}

macro_rules! require_broker {
    () => {
        match broker() {
            Some(b) => b,
            None => {
                eprintln!("INTEROP_BROKER not set; skipping");
                return;
            }
        }
    };
}

const WAIT: Duration = Duration::from_secs(15);

// ------------------------------------------------------------------------------------
// MQTT 3.1.1
// ------------------------------------------------------------------------------------

mod v4 {
    use super::*;
    use rumqttc::{AsyncClient, Event, EventLoop, MqttOptions, Packet, QoS};

    pub fn client(id: &str) -> (AsyncClient, EventLoop) {
        let mut o = MqttOptions::new(id, host(), port());
        o.set_keep_alive(Duration::from_secs(10));
        AsyncClient::new(o, 20)
    }

    pub async fn until<T>(
        ev: &mut EventLoop,
        mut f: impl FnMut(&Event) -> Option<T>,
    ) -> Result<T, String> {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let e = timeout(left, ev.poll())
                .await
                .map_err(|_| "timed out".to_string())?
                .map_err(|e| format!("{e:?}"))?;
            if let Some(t) = f(&e) {
                return Ok(t);
            }
        }
    }

    #[tokio::test]
    async fn qos_roundtrip_v4() {
        let b = require_broker!();
        let topic = uniq("v4");
        let (c, mut ev) = client(&format!("v4-{}", std::process::id()));
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::ConnAck(_))).then_some(())
        })
        .await
        .unwrap();
        c.subscribe(format!("{topic}/#"), QoS::ExactlyOnce)
            .await
            .unwrap();
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
        })
        .await
        .unwrap();
        for (i, qos) in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce]
            .into_iter()
            .enumerate()
        {
            c.publish(format!("{topic}/{i}"), qos, false, vec![i as u8; 100])
                .await
                .unwrap();
        }
        let mut got = BTreeSet::new();
        until(&mut ev, |e| {
            if let Event::Incoming(Packet::Publish(p)) = e {
                got.insert((p.topic.clone(), p.qos as u8));
            }
            (got.len() == 3).then_some(())
        })
        .await
        .unwrap();
        let qos: Vec<u8> = got.iter().map(|(_, q)| *q).collect();
        assert_eq!(qos, vec![0, 1, 2], "[{b}] delivered QoS");
    }
}

// ------------------------------------------------------------------------------------
// MQTT 5
// ------------------------------------------------------------------------------------

mod v5 {
    use super::*;
    use rumqttc::v5::mqttbytes::v5::{
        AuthProperties, DisconnectReasonCode, Packet, PubAckReason, PublishProperties,
        SubscribeProperties,
    };
    use rumqttc::v5::mqttbytes::QoS;
    use rumqttc::v5::{
        AsyncClient, AuthManager, ConnectionError, Event, EventLoop, MqttOptions, StateError,
    };

    pub fn options(id: &str) -> MqttOptions {
        let mut o = MqttOptions::new(id, host(), port());
        o.set_keep_alive(Duration::from_secs(10));
        o
    }

    pub async fn until<T>(
        ev: &mut EventLoop,
        mut f: impl FnMut(&Event) -> Option<T>,
    ) -> Result<T, ConnectionError> {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let e = match timeout(left, ev.poll()).await {
                Ok(r) => r?,
                Err(_) => panic!("timed out waiting for event"),
            };
            if std::env::var_os("INTEROP_TRACE").is_some() {
                eprintln!("  event: {e:?}");
            }
            if let Some(t) = f(&e) {
                return Ok(t);
            }
        }
    }

    async fn connected(o: MqttOptions) -> (AsyncClient, EventLoop) {
        let (c, mut ev) = AsyncClient::new(o, 20);
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::ConnAck(_))).then_some(())
        })
        .await
        .unwrap();
        (c, ev)
    }

    async fn suback(ev: &mut EventLoop) {
        until(ev, |e| {
            matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn qos_roundtrip_with_user_properties() {
        let b = require_broker!();
        let topic = uniq("v5");
        let (c, mut ev) = connected(options(&format!("v5-rt-{}", std::process::id()))).await;
        c.subscribe(format!("{topic}/#"), QoS::ExactlyOnce)
            .await
            .unwrap();
        suback(&mut ev).await;
        for (i, qos) in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce]
            .into_iter()
            .enumerate()
        {
            let props = PublishProperties {
                user_properties: vec![("idx".into(), i.to_string())],
                content_type: Some("application/octet-stream".into()),
                ..Default::default()
            };
            c.publish_with_properties(format!("{topic}/{i}"), qos, false, vec![i as u8; 64], props)
                .await
                .unwrap();
        }
        let mut got = Vec::new();
        until(&mut ev, |e| {
            if let Event::Incoming(Packet::Publish(p)) = e {
                let props = p.properties.clone().unwrap_or_default();
                got.push((p.qos as u8, props.user_properties, props.content_type));
            }
            (got.len() == 3).then_some(())
        })
        .await
        .unwrap();
        got.sort();
        for (i, (qos, up, ct)) in got.into_iter().enumerate() {
            assert_eq!(qos, i as u8, "[{b}] qos");
            assert_eq!(
                up,
                vec![("idx".to_string(), i.to_string())],
                "[{b}] user props"
            );
            assert_eq!(
                ct.as_deref(),
                Some("application/octet-stream"),
                "[{b}] content type"
            );
        }
    }

    /// The broker puts Subscription Identifiers on delivered PUBLISH packets; before #5
    /// rumqttc double-counted that property byte and misread the payload boundary.
    #[tokio::test]
    async fn subscription_identifiers_are_decoded() {
        let b = require_broker!();
        let topic = uniq("subid");
        let (c, mut ev) = connected(options(&format!("v5-sid-{}", std::process::id()))).await;
        for (filter, id) in [(format!("{topic}/#"), 7usize), (format!("{topic}/a"), 300)] {
            let props = SubscribeProperties {
                id: Some(id),
                user_properties: vec![],
            };
            c.subscribe_with_properties(filter, QoS::AtLeastOnce, props)
                .await
                .unwrap();
            suback(&mut ev).await;
        }
        let payload = b"payload-after-the-properties".to_vec();
        let props = PublishProperties {
            user_properties: vec![("after".into(), "subid".into())],
            ..Default::default()
        };
        c.publish_with_properties(
            format!("{topic}/a"),
            QoS::AtLeastOnce,
            false,
            payload.clone(),
            props,
        )
        .await
        .unwrap();

        // Overlapping subscriptions: the broker may send one PUBLISH carrying both ids or
        // one per subscription (MQTT 5 §3.3.4). Collect for a short while.
        let mut ids = BTreeSet::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(e) = timeout(left, ev.poll()).await else {
                break;
            };
            if let Event::Incoming(Packet::Publish(p)) = e.unwrap() {
                assert_eq!(&p.payload[..], &payload[..], "[{b}] payload boundary");
                let pp = p.properties.unwrap_or_default();
                assert_eq!(pp.user_properties, vec![("after".into(), "subid".into())]);
                ids.extend(pp.subscription_identifiers);
            }
        }
        assert_eq!(
            ids,
            BTreeSet::from([7, 300]),
            "[{b}] subscription identifiers"
        );
    }

    /// A second connection with the same client id makes the broker DISCONNECT the first
    /// with 0x8E Session taken over.
    #[tokio::test]
    async fn session_takeover_disconnect_is_decoded() {
        let b = require_broker!();
        let id = format!("v5-takeover-{}", std::process::id());
        let (_c1, mut ev1) = connected(options(&id)).await;
        let (_c2, _ev2) = connected(options(&id)).await;
        let err = until(&mut ev1, |_| None::<()>).await.unwrap_err();
        match err {
            ConnectionError::MqttState(StateError::ServerDisconnect { reason_code, .. }) => {
                assert_eq!(reason_code, DisconnectReasonCode::SessionTakenOver, "[{b}]")
            }
            // MQTT 5 §3.1.4: the server sends DISCONNECT 0x8E to the existing client.
            other => panic!("[{b}] expected DISCONNECT 0x8E, first client ended with {other:?}"),
        }
    }

    /// Manual acks given newest-first plus one rejection: rumqttc must emit them in
    /// arrival order, the broker must accept them, and a resumed session must have
    /// nothing left to redeliver.
    #[tokio::test]
    async fn out_of_order_manual_acks_are_accepted() {
        let b = require_broker!();
        let topic = uniq("acks");
        let id = format!("v5-acks-{}", std::process::id());
        let mut o = options(&id);
        o.set_manual_acks(true);
        o.set_clean_start(true);
        o.set_session_expiry_interval(Some(60));
        let (sub, mut ev) = connected(o).await;
        sub.subscribe(&topic, QoS::AtLeastOnce).await.unwrap();
        suback(&mut ev).await;

        let (publ, mut pev) = connected(options(&format!("{id}-pub"))).await;
        tokio::spawn(async move { while pev.poll().await.is_ok() {} });
        for i in 0..4u8 {
            publ.publish(&topic, QoS::AtLeastOnce, false, vec![i])
                .await
                .unwrap();
        }

        // Ack whatever is in flight, newest first, whenever delivery goes quiet. A broker
        // may keep several QoS 1 messages in flight (EMQX, Mosquitto) or only one
        // (HiveMQ CE waits for each PUBACK); MQTT allows both, so the test adapts.
        let mut arrival = Vec::new();
        let mut held = Vec::new();
        let mut sent = Vec::new();
        let mut max_window = 0;
        let deadline = Instant::now() + WAIT;
        while sent.len() < 4 {
            assert!(
                Instant::now() < deadline,
                "[{b}] timed out: arrival {arrival:?}, sent {sent:?}"
            );
            match timeout(Duration::from_millis(700), ev.poll()).await {
                Ok(r) => match r.unwrap() {
                    Event::Incoming(Packet::Publish(p)) => {
                        arrival.push(p.pkid);
                        held.push(p);
                        max_window = max_window.max(held.len());
                    }
                    Event::Outgoing(rumqttc::Outgoing::PubAck(pkid)) => sent.push(pkid),
                    _ => {}
                },
                Err(_) => {
                    for p in held.drain(..).rev() {
                        if p.payload[..] == [3] {
                            sub.ack_with_reason(
                                &p,
                                PubAckReason::ImplementationSpecificError,
                                None,
                            )
                            .await
                            .unwrap();
                        } else {
                            sub.ack(&p).await.unwrap();
                        }
                    }
                }
            }
        }
        eprintln!("[{b}] QoS 1 messages in flight at once: up to {max_window}");
        assert_eq!(sent, arrival, "[{b}] PUBACKs leave in arrival order");

        // Let the acks reach the broker, then resume the session: nothing to redeliver.
        tokio::time::sleep(Duration::from_millis(500)).await;
        sub.disconnect().await.unwrap();
        let _ = timeout(Duration::from_secs(2), async {
            while ev.poll().await.is_ok() {}
        })
        .await;
        let mut o = options(&id);
        o.set_clean_start(false);
        o.set_session_expiry_interval(Some(60));
        let (_sub2, mut ev2) = AsyncClient::new(o, 20);
        let present = until(&mut ev2, |e| match e {
            Event::Incoming(Packet::ConnAck(ack)) => Some(ack.session_present),
            _ => None,
        })
        .await
        .unwrap();
        assert!(present, "[{b}] session should resume");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(e) = timeout(left, ev2.poll()).await else {
                break;
            };
            if let Event::Incoming(Packet::Publish(p)) = e.unwrap() {
                panic!("[{b}] redelivered an acknowledged message: {p:?}");
            }
        }
    }

    // --------------------------------------------------------------------------------
    // Enhanced authentication: SCRAM-SHA-256 (RFC 5802 / RFC 7677) through AuthManager.
    // --------------------------------------------------------------------------------

    use base64::Engine;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }

    fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
        let mut block = salt.to_vec();
        block.extend_from_slice(&1u32.to_be_bytes());
        let mut u = hmac(password, &block);
        let mut out = u.clone();
        for _ in 1..iterations {
            u = hmac(password, &u);
            out.iter_mut().zip(&u).for_each(|(o, x)| *o ^= x);
        }
        out
    }

    #[derive(Debug)]
    struct Scram {
        user: String,
        password: String,
        client_nonce: String,
        expected_server_signature: Option<Vec<u8>>,
    }

    impl Scram {
        fn new(user: &str, password: &str) -> Self {
            let nonce: [u8; 18] = std::array::from_fn(|i| {
                (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
                    >> (i % 8 * 8)) as u8
                    ^ (i as u8).wrapping_mul(37)
            });
            Scram {
                user: user.into(),
                password: password.into(),
                client_nonce: B64.encode(nonce),
                expected_server_signature: None,
            }
        }

        fn client_first_bare(&self) -> String {
            format!("n={},r={}", self.user, self.client_nonce)
        }

        fn client_first(&self) -> Bytes {
            Bytes::from(format!("n,,{}", self.client_first_bare()))
        }

        fn client_final(&mut self, server_first: &str) -> Result<String, String> {
            let mut nonce = None;
            let mut salt = None;
            let mut iters = None;
            for part in server_first.split(',') {
                match part.split_at(2) {
                    ("r=", v) => nonce = Some(v.to_string()),
                    ("s=", v) => salt = Some(B64.decode(v).map_err(|e| e.to_string())?),
                    ("i=", v) => iters = Some(v.parse::<u32>().map_err(|e| e.to_string())?),
                    _ => {}
                }
            }
            let nonce = nonce.ok_or("server-first without nonce")?;
            if !nonce.starts_with(&self.client_nonce) {
                return Err("server nonce does not extend ours".into());
            }
            let salted = pbkdf2(
                self.password.as_bytes(),
                &salt.ok_or("no salt")?,
                iters.ok_or("no iteration count")?,
            );
            let without_proof = format!("c=biws,r={nonce}");
            let auth_message = format!(
                "{},{server_first},{without_proof}",
                self.client_first_bare()
            );
            let client_key = hmac(&salted, b"Client Key");
            let stored_key = Sha256::digest(&client_key);
            let signature = hmac(&stored_key, auth_message.as_bytes());
            let proof: Vec<u8> = client_key
                .iter()
                .zip(&signature)
                .map(|(a, b)| a ^ b)
                .collect();
            let server_key = hmac(&salted, b"Server Key");
            self.expected_server_signature = Some(hmac(&server_key, auth_message.as_bytes()));
            Ok(format!("{without_proof},p={}", B64.encode(proof)))
        }

        fn verify_server_final(&self, server_final: &[u8]) -> bool {
            let s = String::from_utf8_lossy(server_final);
            let v = s.strip_prefix("v=").and_then(|v| B64.decode(v).ok());
            v.is_some() && v == self.expected_server_signature
        }
    }

    #[derive(Debug, Clone)]
    struct ScramManager(Arc<Mutex<Scram>>);

    impl AuthManager for ScramManager {
        fn auth_continue(
            &mut self,
            props: Option<AuthProperties>,
        ) -> Result<Option<AuthProperties>, String> {
            let props = props.ok_or("AUTH without properties")?;
            if props.method.as_deref() != Some("SCRAM-SHA-256") {
                return Err(format!("unexpected method {:?}", props.method));
            }
            let server_first = String::from_utf8(props.data.ok_or("no server-first")?.to_vec())
                .map_err(|e| e.to_string())?;
            let client_final = self.0.lock().unwrap().client_final(&server_first)?;
            Ok(Some(AuthProperties {
                method: Some("SCRAM-SHA-256".into()),
                data: Some(Bytes::from(client_final)),
                reason: None,
                user_properties: vec![],
            }))
        }
    }

    fn scram_options(id: &str, password: &str) -> Option<(MqttOptions, Arc<Mutex<Scram>>)> {
        let port: u16 = std::env::var("INTEROP_SCRAM_PORT").ok()?.parse().ok()?;
        let user = std::env::var("INTEROP_SCRAM_USER").ok()?;
        let scram = Arc::new(Mutex::new(Scram::new(&user, password)));
        let mut o = MqttOptions::new(id, host(), port);
        o.set_authentication_method(Some("SCRAM-SHA-256".into()));
        o.set_authentication_data(Some(scram.lock().unwrap().client_first()));
        o.set_auth_manager(Arc::new(Mutex::new(ScramManager(scram.clone()))));
        Some((o, scram))
    }

    /// RFC 7677 §3 test vector, so the SCRAM client is checked without a broker.
    #[test]
    fn scram_sha256_matches_rfc7677_vector() {
        let mut s = Scram {
            user: "user".into(),
            password: "pencil".into(),
            client_nonce: "rOprNGfwEbeRWgbNEkqO".into(),
            expected_server_signature: None,
        };
        assert_eq!(&s.client_first()[..], b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        assert_eq!(
            s.client_final(server_first).unwrap(),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
             p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert!(s.verify_server_final(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
        assert!(!s.verify_server_final(b"v=AAAA"));
    }

    #[tokio::test]
    async fn enhanced_auth_scram_sha256() {
        let b = require_broker!();
        let Ok(password) = std::env::var("INTEROP_SCRAM_PASSWORD") else {
            eprintln!("[{b}] no SCRAM listener configured; skipping");
            return;
        };
        let (o, scram) = scram_options(&format!("v5-scram-{}", std::process::id()), &password)
            .expect("INTEROP_SCRAM_PORT / INTEROP_SCRAM_USER");
        let (c, mut ev) = AsyncClient::new(o, 20);
        let ack = until(&mut ev, |e| match e {
            Event::Incoming(Packet::ConnAck(a)) => Some(a.clone()),
            _ => None,
        })
        .await
        .unwrap();
        let server_final = ack
            .properties
            .and_then(|p| p.authentication_data)
            .expect("CONNACK carries server-final-message");
        assert!(
            scram.lock().unwrap().verify_server_final(&server_final),
            "[{b}] server signature did not verify: {:?}",
            String::from_utf8_lossy(&server_final)
        );

        // The authenticated session works.
        let topic = uniq("scram");
        c.subscribe(&topic, QoS::AtLeastOnce).await.unwrap();
        suback(&mut ev).await;
        c.publish(&topic, QoS::AtLeastOnce, false, "ok")
            .await
            .unwrap();
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::Publish(_))).then_some(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn enhanced_auth_wrong_password_is_rejected() {
        let b = require_broker!();
        if std::env::var("INTEROP_SCRAM_PASSWORD").is_err() {
            eprintln!("[{b}] no SCRAM listener configured; skipping");
            return;
        }
        let (o, _) = scram_options(&format!("v5-scram-bad-{}", std::process::id()), "wrong")
            .expect("INTEROP_SCRAM_PORT / INTEROP_SCRAM_USER");
        let (_c, mut ev) = AsyncClient::new(o, 20);
        let err = until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::ConnAck(_))).then_some(())
        })
        .await
        .expect_err("a wrong password must not connect");
        eprintln!("[{b}] wrong password rejected with {err:?}");
    }
}
