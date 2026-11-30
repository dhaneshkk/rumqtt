//! Broker behaviour checked end to end with rumqttc against an in-process rumqttd:
//!
//! * delivery QoS is min(publish QoS, granted QoS) [MQTT-3.8.4-8] — rumqttd used to deliver
//!   every message at the subscription's QoS, upgrading QoS 0/1 to 2;
//! * MQTT 5 session lifetime follows Session Expiry Interval, not Clean Start
//!   (§3.1.2.4, §3.1.2.11.2) — rumqttd used to drop the session of a client that connected
//!   with Clean Start = 1 even when it asked for an expiry;
//! * MQTT 3.1.1 Clean Session semantics are unchanged;
//! * a kept MQTT 5 session expires after its Session Expiry Interval, which DISCONNECT may
//!   change (but not from 0);
//! * on session takeover an MQTT 5 client gets DISCONNECT 0x8E, a 3.1.1 client none.

use std::net::TcpListener;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::time::{timeout, Instant};

struct Ports {
    v4: u16,
    v5: u16,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// One broker for the whole test binary, with a 3.1.1 and an MQTT 5 listener.
fn broker() -> &'static Ports {
    static PORTS: OnceLock<Ports> = OnceLock::new();
    PORTS.get_or_init(|| {
        let ports = Ports {
            v4: free_port(),
            v5: free_port(),
        };
        let listener = |proto: &str, port: u16| {
            format!(
                "[{proto}.1]\nname = \"{proto}\"\nlisten = \"127.0.0.1:{port}\"\n\
                 next_connection_delay_ms = 1\n[{proto}.1.connections]\n\
                 connection_timeout_ms = 60000\nmax_payload_size = 65536\n\
                 max_inflight_count = 100\ndynamic_filters = true\n"
            )
        };
        let toml = format!(
            "id = 0\n[router]\nid = 0\nmax_connections = 100\nmax_outgoing_packet_count = 200\n\
             max_segment_size = 104857600\nmax_segment_count = 10\n{}{}",
            listener("v4", ports.v4),
            listener("v5", ports.v5)
        );
        let cfg: rumqttd::Config = config::Config::builder()
            .add_source(config::File::from_str(&toml, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        std::thread::spawn(move || rumqttd::Broker::new(cfg).start().unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        for port in [ports.v4, ports.v5] {
            while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                assert!(std::time::Instant::now() < deadline, "broker did not start");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        ports
    })
}

fn uniq(tag: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{tag}-{n}")
}

const WAIT: Duration = Duration::from_secs(10);

mod v4 {
    use super::*;
    use rumqttc::{AsyncClient, Event, EventLoop, MqttOptions, Packet, QoS};

    async fn connect(id: &str, clean: bool) -> (AsyncClient, EventLoop, bool) {
        let mut o = MqttOptions::new(id, "127.0.0.1", broker().v4);
        o.set_clean_session(clean);
        let (c, mut ev) = AsyncClient::new(o, 20);
        let present = until(&mut ev, |e| match e {
            Event::Incoming(Packet::ConnAck(a)) => Some(a.session_present),
            _ => None,
        })
        .await;
        (c, ev, present)
    }

    async fn until<T>(ev: &mut EventLoop, mut f: impl FnMut(&Event) -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let e = timeout(left, ev.poll()).await.expect("timed out").unwrap();
            if let Some(t) = f(&e) {
                return t;
            }
        }
    }

    async fn delivered_qos(sub_qos: QoS, pub_qos: &[QoS]) -> Vec<u8> {
        let topic = uniq("v4/qos");
        let (c, mut ev, _) = connect(&uniq("v4-sub"), true).await;
        c.subscribe(format!("{topic}/#"), sub_qos).await.unwrap();
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
        })
        .await;
        for (i, q) in pub_qos.iter().enumerate() {
            c.publish(format!("{topic}/{i}"), *q, false, vec![i as u8])
                .await
                .unwrap();
        }
        let mut got = vec![None; pub_qos.len()];
        until(&mut ev, |e| {
            if let Event::Incoming(Packet::Publish(p)) = e {
                got[p.payload[0] as usize] = Some(p.qos as u8);
            }
            got.iter().all(Option::is_some).then_some(())
        })
        .await;
        got.into_iter().map(Option::unwrap).collect()
    }

    #[tokio::test]
    async fn delivery_qos_is_min_of_publish_and_subscription() {
        let all = [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce];
        assert_eq!(delivered_qos(QoS::ExactlyOnce, &all).await, vec![0, 1, 2]);
        assert_eq!(delivered_qos(QoS::AtLeastOnce, &all).await, vec![0, 1, 1]);
        assert_eq!(delivered_qos(QoS::AtMostOnce, &all).await, vec![0, 0, 0]);
    }

    #[tokio::test]
    async fn clean_session_false_still_persists() {
        let id = uniq("v4-persist");
        let (c, mut ev, present) = connect(&id, false).await;
        assert!(!present);
        c.subscribe("v4/persist/#", QoS::AtLeastOnce).await.unwrap();
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
        })
        .await;
        c.disconnect().await.unwrap();
        let _ = timeout(Duration::from_secs(2), async {
            while ev.poll().await.is_ok() {}
        })
        .await;
        let (_c, _ev, present) = connect(&id, false).await;
        assert!(present, "3.1.1 Clean Session = 0 must resume the session");
    }
}

mod v4_takeover {
    use super::*;
    use rumqttc::{AsyncClient, Event, MqttOptions, Packet};

    /// MQTT 3.1.1 servers never send DISCONNECT: the old connection is just closed.
    #[tokio::test]
    #[cfg_attr(feature = "allow-duplicate-clientid", ignore = "takeover disabled by feature")]
    async fn takeover_closes_without_disconnect_packet() {
        let id = uniq("v4-takeover");
        let connect = || AsyncClient::new(MqttOptions::new(&id, "127.0.0.1", broker().v4), 10);
        let (_c1, mut ev1) = connect();
        loop {
            if let Event::Incoming(Packet::ConnAck(_)) = ev1.poll().await.unwrap() {
                break;
            }
        }
        let (_c2, mut ev2) = connect();
        tokio::spawn(async move { while ev2.poll().await.is_ok() {} });
        let ended = timeout(WAIT, async {
            loop {
                match ev1.poll().await {
                    Ok(Event::Incoming(Packet::Disconnect)) => return Err("got DISCONNECT"),
                    Ok(_) => {}
                    Err(_) => return Ok(()),
                }
            }
        })
        .await
        .expect("old connection was not closed");
        assert_eq!(ended, Ok(()));
    }
}

mod v5 {
    use super::*;
    use rumqttc::v5::mqttbytes::v5::Packet;
    use rumqttc::v5::mqttbytes::QoS;
    use rumqttc::v5::{AsyncClient, Event, EventLoop, MqttOptions};

    async fn until<T>(ev: &mut EventLoop, mut f: impl FnMut(&Event) -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let e = timeout(left, ev.poll()).await.expect("timed out").unwrap();
            if let Some(t) = f(&e) {
                return t;
            }
        }
    }

    async fn connect(
        id: &str,
        clean_start: bool,
        expiry: Option<u32>,
    ) -> (AsyncClient, EventLoop, bool) {
        let mut o = MqttOptions::new(id, "127.0.0.1", broker().v5);
        o.set_clean_start(clean_start);
        o.set_session_expiry_interval(expiry);
        let (c, mut ev) = AsyncClient::new(o, 20);
        let present = until(&mut ev, |e| match e {
            Event::Incoming(Packet::ConnAck(a)) => Some(a.session_present),
            _ => None,
        })
        .await;
        (c, ev, present)
    }

    async fn close(c: AsyncClient, mut ev: EventLoop) {
        c.disconnect().await.unwrap();
        let _ = timeout(Duration::from_secs(2), async {
            while ev.poll().await.is_ok() {}
        })
        .await;
    }

    #[tokio::test]
    async fn delivery_qos_is_min_of_publish_and_subscription() {
        for (sub, want) in [
            (QoS::ExactlyOnce, vec![0, 1, 2]),
            (QoS::AtLeastOnce, vec![0, 1, 1]),
            (QoS::AtMostOnce, vec![0, 0, 0]),
        ] {
            let topic = uniq("v5/qos");
            let (c, mut ev, _) = connect(&uniq("v5-sub"), true, None).await;
            c.subscribe(format!("{topic}/#"), sub).await.unwrap();
            until(&mut ev, |e| {
                matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
            })
            .await;
            for (i, q) in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce]
                .into_iter()
                .enumerate()
            {
                c.publish(format!("{topic}/{i}"), q, false, vec![i as u8])
                    .await
                    .unwrap();
            }
            let mut got = vec![None; 3];
            until(&mut ev, |e| {
                if let Event::Incoming(Packet::Publish(p)) = e {
                    got[p.payload[0] as usize] = Some(p.qos as u8);
                }
                got.iter().all(Option::is_some).then_some(())
            })
            .await;
            let got: Vec<u8> = got.into_iter().map(Option::unwrap).collect();
            assert_eq!(got, want, "subscription {sub:?}");
        }
    }

    /// Clean Start = 1 with an expiry: a fresh session that still outlives the connection,
    /// and messages published while offline are delivered on resume.
    #[tokio::test]
    async fn session_expiry_keeps_session_even_with_clean_start() {
        let id = uniq("v5-expiry");
        let topic = uniq("v5/offline");
        let (c, ev, present) = connect(&id, true, Some(60)).await;
        assert!(!present);
        c.subscribe(&topic, QoS::AtLeastOnce).await.unwrap();
        let mut ev = ev;
        until(&mut ev, |e| {
            matches!(e, Event::Incoming(Packet::SubAck(_))).then_some(())
        })
        .await;
        close(c, ev).await;

        let (p, mut pev, _) = connect(&uniq("v5-pub"), true, None).await;
        p.publish(&topic, QoS::AtLeastOnce, false, "while-offline")
            .await
            .unwrap();
        until(&mut pev, |e| {
            matches!(e, Event::Incoming(Packet::PubAck(_))).then_some(())
        })
        .await;

        let (_c, mut ev, present) = connect(&id, false, Some(60)).await;
        assert!(present, "Session Expiry > 0 must keep the session");
        let payload = until(&mut ev, |e| match e {
            Event::Incoming(Packet::Publish(p)) => Some(p.payload.clone()),
            _ => None,
        })
        .await;
        assert_eq!(&payload[..], b"while-offline");
    }

    #[tokio::test]
    async fn no_expiry_ends_session_on_disconnect() {
        let id = uniq("v5-noexpiry");
        let (c, ev, _) = connect(&id, false, None).await;
        close(c, ev).await;
        let (_c, _ev, present) = connect(&id, false, None).await;
        assert!(
            !present,
            "Session Expiry 0: the session ends with the connection"
        );
    }

    #[tokio::test]
    async fn clean_start_discards_a_kept_session() {
        let id = uniq("v5-cleanstart");
        let (c, ev, _) = connect(&id, false, Some(60)).await;
        close(c, ev).await;
        let (_c, _ev, present) = connect(&id, true, Some(60)).await;
        assert!(
            !present,
            "Clean Start = 1 must discard the existing session"
        );
    }

    #[tokio::test]
    #[cfg_attr(feature = "allow-duplicate-clientid", ignore = "takeover disabled by feature")]
    async fn takeover_sends_session_taken_over() {
        use rumqttc::v5::mqttbytes::v5::DisconnectReasonCode;
        use rumqttc::v5::{ConnectionError, StateError};
        let id = uniq("v5-takeover");
        let (_c1, mut ev1, _) = connect(&id, true, None).await;
        let (_c2, mut ev2, _) = connect(&id, true, None).await;
        tokio::spawn(async move { while ev2.poll().await.is_ok() {} });
        let err = timeout(WAIT, async {
            loop {
                if let Err(e) = ev1.poll().await {
                    return e;
                }
            }
        })
        .await
        .expect("old connection was not closed");
        match err {
            ConnectionError::MqttState(StateError::ServerDisconnect { reason_code, .. }) => {
                assert_eq!(reason_code, DisconnectReasonCode::SessionTakenOver)
            }
            other => panic!("expected DISCONNECT 0x8E, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn kept_session_expires_after_its_interval() {
        let id = uniq("v5-expires");
        let (c, ev, _) = connect(&id, true, Some(1)).await;
        close(c, ev).await;
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let (_c, _ev, present) = connect(&id, false, Some(1)).await;
        assert!(
            !present,
            "a session must end once its expiry interval has passed"
        );
    }

    #[tokio::test]
    async fn unexpired_session_survives_its_interval_boundary() {
        let id = uniq("v5-not-yet");
        let (c, ev, _) = connect(&id, true, Some(30)).await;
        close(c, ev).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let (_c, _ev, present) = connect(&id, false, Some(30)).await;
        assert!(present);
    }

    /// Raw MQTT 5 CONNECT (Clean Start 0, given expiry) then DISCONNECT carrying a
    /// Session Expiry Interval property: rumqttc cannot send DISCONNECT properties.
    fn raw_connect_then_disconnect(id: &str, connect_expiry: u32, disconnect_expiry: u32) {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", broker().v5)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        let mut var = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x00, 0, 60];
        var.extend([5, 0x11]);
        var.extend(connect_expiry.to_be_bytes());
        var.extend((id.len() as u16).to_be_bytes());
        var.extend(id.as_bytes());
        assert!(var.len() < 128);
        let mut pkt = vec![0x10, var.len() as u8];
        pkt.extend(var);
        s.write_all(&pkt).unwrap();
        let mut head = [0u8; 2];
        s.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 0x20, "expected CONNACK");
        let mut rest = vec![0u8; head[1] as usize];
        s.read_exact(&mut rest).unwrap();
        let mut disc = vec![0xE0, 7, 0x00, 5, 0x11];
        disc.extend(disconnect_expiry.to_be_bytes());
        s.write_all(&disc).unwrap();
        // The broker closes the connection after DISCONNECT.
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf);
    }

    #[tokio::test]
    async fn disconnect_can_end_a_kept_session() {
        let id = uniq("v5-disc0");
        raw_connect_then_disconnect(&id, 60, 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_c, _ev, present) = connect(&id, false, Some(60)).await;
        assert!(
            !present,
            "DISCONNECT with Session Expiry 0 ends the session"
        );
    }

    #[tokio::test]
    async fn disconnect_cannot_extend_a_zero_expiry() {
        let id = uniq("v5-disc-extend");
        raw_connect_then_disconnect(&id, 0, 60);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_c, _ev, present) = connect(&id, false, Some(60)).await;
        assert!(
            !present,
            "Session Expiry 0 at CONNECT cannot be raised at DISCONNECT"
        );
    }
}
