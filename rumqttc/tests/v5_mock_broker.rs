//! MQTT 5 client behaviour against an in-process mock broker:
//! enhanced authentication (§4.12) and in-order manual acks ([MQTT-4.6.0-2]).
//!
//! Exchange exercised:
//!   CONNECT → AUTH(Continue, "c1") → AUTH(Continue, "r:c1") → CONNACK
//!   client.reauth() → AUTH(Re-authenticate) → AUTH(Continue, "c2")
//!                  → AUTH(Continue, "r:c2") → AUTH(Success)

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rumqttc::v5::mqttbytes::v5::{
    Auth, AuthProperties, AuthReasonCode, ConnAck, ConnectReturnCode, Packet, PubAckReason, Publish,
};
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::{AsyncClient, AuthManager, ConnectionError, Event, MqttOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const METHOD: &str = "TEST-CHALLENGE";

#[derive(Debug, Default)]
struct EchoAuth {
    challenges: Vec<Bytes>,
}

impl AuthManager for EchoAuth {
    fn auth_continue(
        &mut self,
        auth_prop: Option<AuthProperties>,
    ) -> Result<Option<AuthProperties>, String> {
        let props = auth_prop.ok_or("missing auth properties")?;
        if props.method.as_deref() != Some(METHOD) {
            return Err(format!("unexpected method {:?}", props.method));
        }
        let challenge = props.data.ok_or("missing challenge")?;
        let mut answer = b"r:".to_vec();
        answer.extend_from_slice(&challenge);
        self.challenges.push(challenge);
        Ok(Some(props_with(answer)))
    }
}

fn props_with(data: impl Into<Bytes>) -> AuthProperties {
    AuthProperties {
        method: Some(METHOD.into()),
        data: Some(data.into()),
        reason: None,
        user_properties: vec![],
    }
}

fn auth(code: AuthReasonCode, props: Option<AuthProperties>) -> Packet {
    Packet::Auth(Auth {
        code,
        properties: props,
    })
}

struct Wire {
    stream: TcpStream,
    buf: BytesMut,
}

impl Wire {
    async fn read(&mut self) -> Packet {
        loop {
            match Packet::read(&mut self.buf, None) {
                Ok(p) => return p,
                Err(rumqttc::v5::mqttbytes::Error::InsufficientBytes(_)) => {
                    let n = self.stream.read_buf(&mut self.buf).await.unwrap();
                    assert!(n > 0, "client closed the connection");
                }
                Err(e) => panic!("broker failed to decode: {e:?}"),
            }
        }
    }

    async fn write(&mut self, packet: Packet) {
        let mut out = BytesMut::new();
        packet.write(&mut out, None).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    async fn expect_auth(&mut self, code: AuthReasonCode, data: &[u8]) {
        match self.read().await {
            Packet::Auth(a) => {
                assert_eq!(a.code, code);
                let p = a.properties.expect("client AUTH without properties");
                assert_eq!(p.method.as_deref(), Some(METHOD));
                assert_eq!(p.data.as_deref(), Some(data));
            }
            other => panic!("expected AUTH, got {other:?}"),
        }
    }
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn accept(listener: &TcpListener) -> Wire {
    let (stream, _) = listener.accept().await.unwrap();
    let mut wire = Wire {
        stream,
        buf: BytesMut::new(),
    };
    assert!(matches!(wire.read().await, Packet::Connect(..)));
    wire
}

fn connack() -> Packet {
    Packet::ConnAck(ConnAck {
        session_present: false,
        code: ConnectReturnCode::Success,
        properties: None,
    })
}

#[tokio::test]
async fn connect_and_reauth_with_challenge_response() {
    let (listener, port) = listen().await;

    let broker = tokio::spawn(async move {
        let mut wire = accept(&listener).await;
        wire.write(auth(AuthReasonCode::Continue, Some(props_with(&b"c1"[..]))))
            .await;
        wire.expect_auth(AuthReasonCode::Continue, b"r:c1").await;
        wire.write(connack()).await;

        // Client-initiated re-authentication.
        match wire.read().await {
            Packet::Auth(a) => assert_eq!(a.code, AuthReasonCode::ReAuthentivate),
            other => panic!("expected re-auth, got {other:?}"),
        }
        wire.write(auth(AuthReasonCode::Continue, Some(props_with(&b"c2"[..]))))
            .await;
        wire.expect_auth(AuthReasonCode::Continue, b"r:c2").await;
        wire.write(auth(AuthReasonCode::Success, None)).await;
        wire
    });

    let manager = Arc::new(Mutex::new(EchoAuth::default()));
    let mut options = MqttOptions::new("auth-client", "127.0.0.1", port);
    options.set_auth_manager(manager.clone());
    let (client, mut eventloop) = AsyncClient::new(options, 10);

    let mut saw_connack = false;
    let mut auth_success = false;
    let run = async {
        loop {
            match eventloop.poll().await.unwrap() {
                Event::Incoming(Packet::ConnAck(_)) => {
                    saw_connack = true;
                    client
                        .reauth(Some(props_with(&b"start"[..])))
                        .await
                        .unwrap();
                }
                Event::Incoming(Packet::Auth(a)) if a.code == AuthReasonCode::Success => {
                    auth_success = true;
                    break;
                }
                _ => {}
            }
        }
    };
    timeout(Duration::from_secs(10), run)
        .await
        .expect("timed out");
    let _wire = broker.await.unwrap();

    assert!(saw_connack);
    assert!(auth_success);
    let challenges = &manager.lock().unwrap().challenges;
    assert_eq!(challenges, &vec![Bytes::from("c1"), Bytes::from("c2")]);
}

#[tokio::test]
async fn auth_challenge_without_manager_fails_connect() {
    let (listener, port) = listen().await;
    let broker = tokio::spawn(async move {
        let mut wire = accept(&listener).await;
        wire.write(auth(AuthReasonCode::Continue, Some(props_with(&b"c1"[..]))))
            .await;
        // Keep the socket open until the client gives up.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let options = MqttOptions::new("no-manager", "127.0.0.1", port);
    let (_client, mut eventloop) = AsyncClient::new(options, 10);
    let err = timeout(Duration::from_secs(5), eventloop.poll())
        .await
        .expect("timed out")
        .expect_err("connect must fail without an AuthManager");
    assert!(
        matches!(
            err,
            ConnectionError::MqttState(rumqttc::v5::StateError::AuthError(_))
        ),
        "unexpected error {err:?}"
    );
    broker.abort();
}

#[tokio::test]
async fn manual_acks_reach_the_wire_in_arrival_order() {
    let (listener, port) = listen().await;
    let broker = tokio::spawn(async move {
        let mut wire = accept(&listener).await;
        wire.write(connack()).await;
        for pkid in 1..=3u16 {
            let mut p = Publish::new("t", QoS::AtLeastOnce, vec![pkid as u8], None);
            p.pkid = pkid;
            wire.write(Packet::Publish(p)).await;
        }
        let mut seen = Vec::new();
        while seen.len() < 3 {
            if let Packet::PubAck(a) = wire.read().await {
                seen.push((a.pkid, a.reason));
            }
        }
        seen
    });

    let mut options = MqttOptions::new("ordered", "127.0.0.1", port);
    options.set_manual_acks(true);
    let (client, mut eventloop) = AsyncClient::new(options, 10);

    let mut held = Vec::new();
    let run = async {
        loop {
            match eventloop.poll().await.unwrap() {
                Event::Incoming(Packet::Publish(p)) => {
                    held.push(p);
                    if held.len() == 3 {
                        // Ack newest first: 3 (rejected), 2, then 1.
                        client
                            .ack_with_reason(&held[2], PubAckReason::QuotaExceeded, None)
                            .await
                            .unwrap();
                        client.ack(&held[1]).await.unwrap();
                        client.ack(&held[0]).await.unwrap();
                    }
                }
                Event::Outgoing(rumqttc::Outgoing::PubAck(3)) => break,
                _ => {}
            }
        }
    };
    timeout(Duration::from_secs(10), run)
        .await
        .expect("timed out");
    let seen = timeout(Duration::from_secs(5), broker)
        .await
        .expect("broker timed out")
        .unwrap();
    assert_eq!(
        seen,
        vec![
            (1, PubAckReason::Success),
            (2, PubAckReason::Success),
            (3, PubAckReason::QuotaExceeded)
        ]
    );
}
