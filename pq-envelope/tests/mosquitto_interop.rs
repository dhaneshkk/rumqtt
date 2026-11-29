//! Interoperability with Eclipse Mosquitto (https://mosquitto.org/) built on OpenSSL >= 3.5.
//!
//! Skipped unless these are set (see `pq-envelope/interop/build-mosquitto.sh`):
//! * `MOSQUITTO_PREFIX`: install prefix containing `sbin/mosquitto`, `bin/mosquitto_pub`,
//!   `bin/mosquitto_sub`;
//! * `OPENSSL_BIN`: an `openssl` >= 3.5 binary (ML-KEM / ML-DSA), used for the PKI and
//!   for `s_client` checks of what was negotiated;
//! * the dynamic loader must find that OpenSSL (e.g. `LD_LIBRARY_PATH`).
//!
//! The PKI is made by OpenSSL (ML-DSA-65 CA, ML-DSA-65 and ECDSA leaves), so these tests
//! also prove rustls/aws-lc-rs read OpenSSL's ML-DSA keys and certificates. Mosquitto has
//! no key-exchange or signature-algorithm options; post-quantum-only is enforced through
//! OpenSSL's system configuration (`OPENSSL_CONF`, as in `broker/openssl-pq.cnf`).

mod common;

use common::net::free_port;
use rumqtt_pq_envelope::session::{Compression, SessionConfig, SessionOpener, SessionSender};
use rumqtt_pq_envelope::{user_properties, Opener, RecipientKeys, Reject, Sender};
use rumqttc::tokio_rustls::rustls::{
    self,
    crypto::{aws_lc_rs, WebPkiSupportedAlgorithms},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, SignatureVerificationAlgorithm},
    ClientConfig, RootCertStore, SignatureScheme,
};
use rumqttc::{AsyncClient, Event, EventLoop, MqttOptions, Packet, QoS, Transport};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- environment

struct Env {
    prefix: PathBuf,
    openssl: PathBuf,
    dir: PathBuf,
}

impl Env {
    fn get() -> Option<Self> {
        let prefix = PathBuf::from(std::env::var_os("MOSQUITTO_PREFIX")?);
        let openssl = PathBuf::from(std::env::var_os("OPENSSL_BIN")?);
        let dir = std::env::temp_dir().join(format!("rumqtt-mosq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self {
            prefix,
            openssl,
            dir,
        })
    }
    fn p(&self, f: &str) -> String {
        self.dir.join(f).display().to_string()
    }
    fn bin(&self, name: &str) -> PathBuf {
        let sbin = self.prefix.join("sbin").join(name);
        if sbin.exists() {
            sbin
        } else {
            self.prefix.join("bin").join(name)
        }
    }
    fn openssl(&self, args: &[&str]) {
        let out = Command::new(&self.openssl)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// ML-DSA-65 CA; ML-DSA-65 and ECDSA P-256 leaves for servers and clients.
fn make_pki(env: &Env) {
    env.openssl(&[
        "req",
        "-x509",
        "-newkey",
        "mldsa65",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-nodes",
        "-subj",
        "/CN=fleet ML-DSA-65 CA",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:true",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    for (name, alg, eku, san) in [
        (
            "srv-pq",
            "mldsa65",
            "serverAuth",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ),
        (
            "srv-ec",
            "ec",
            "serverAuth",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ),
        ("cli-pq", "mldsa65", "clientAuth", ""),
        ("cli-ec", "ec", "clientAuth", ""),
    ] {
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let mut req = vec!["req", "-newkey", alg];
        if alg == "ec" {
            req.extend(["-pkeyopt", "ec_paramgen_curve:P-256"]);
        }
        let subj = format!("/CN={name}");
        req.extend(["-keyout", &key, "-nodes", "-subj", &subj, "-out", &csr]);
        env.openssl(&req);
        std::fs::write(
            env.dir.join(format!("{name}.ext")),
            format!("extendedKeyUsage={eku}\n{san}\n"),
        )
        .unwrap();
        let (pem, ext) = (format!("{name}.pem"), format!("{name}.ext"));
        env.openssl(&[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            &pem,
            "-days",
            "2",
            "-extfile",
            &ext,
        ]);
    }
    // OpenSSL system configs: post-quantum-only (key exchange + signatures) and classical-only.
    // The shipped config, so CI proves the file users deploy.
    std::fs::write(
        env.dir.join("pq.cnf"),
        include_str!("../broker/openssl-pq.cnf"),
    )
    .unwrap();
    std::fs::write(
        env.dir.join("classical.cnf"),
        "openssl_conf = default_conf\n[default_conf]\nssl_conf = ssl_sect\n[ssl_sect]\n\
         system_default = sd\n[sd]\nGroups = X25519:P-256\n",
    )
    .unwrap();
}

// ---------------------------------------------------------------- processes

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_port(port: u16) {
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "port {port} never opened"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Start Mosquitto with `conf` (written to `<name>.conf`), optionally under an OpenSSL config.
fn mosquitto(env: &Env, name: &str, conf: &str, ossl_conf: Option<&str>, port: u16) -> Proc {
    let path = env.dir.join(format!("{name}.conf"));
    // As root, Mosquitto drops privileges to `mosquitto`/`nobody` and can't read our keys.
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .map(|o| o.stdout.starts_with(b"0\n"))
        .unwrap_or(false);
    let user = if is_root { "user root\n" } else { "" };
    std::fs::write(
        &path,
        format!(
            "{user}log_dest file {}\nlog_type all\n{conf}",
            env.p(&format!("{name}.log"))
        ),
    )
    .unwrap();
    let mut c = Command::new(env.bin("mosquitto"));
    c.arg("-c")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    match ossl_conf {
        Some(f) => c.env("OPENSSL_CONF", env.dir.join(f)),
        None => c.env_remove("OPENSSL_CONF"),
    };
    let p = Proc(c.spawn().unwrap());
    wait_port(port);
    p
}

fn mosq_tls_listener(env: &Env, port: u16, cert: &str) -> String {
    format!(
        "listener {port} 127.0.0.1\nprotocol mqtt\ncafile {}\ncertfile {}\nkeyfile {}\n\
         require_certificate true\nuse_identity_as_username true\nallow_anonymous false\n\
         max_packet_size 65536\n",
        env.p("ca.pem"),
        env.p(&format!("{cert}.pem")),
        env.p(&format!("{cert}.key"))
    )
}

/// Run `mosquitto_pub` once; returns whether it connected and published.
fn mosquitto_pub(
    env: &Env,
    port: u16,
    cert: &str,
    ossl_conf: &str,
    topic: &str,
    msg: &str,
    version: &str,
) -> bool {
    let mut c = Command::new(env.bin("mosquitto_pub"));
    c.args([
        "-h",
        "localhost",
        "-p",
        &port.to_string(),
        "-V",
        version,
        "-q",
        "1",
        "-t",
        topic,
        "-m",
        msg,
    ])
    .args([
        "--cafile",
        &env.p("ca.pem"),
        "--cert",
        &env.p(&format!("{cert}.pem")),
        "--key",
        &env.p(&format!("{cert}.key")),
    ])
    .env("OPENSSL_CONF", env.dir.join(ossl_conf))
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    run_with_timeout(c, Duration::from_secs(10))
}

fn run_with_timeout(mut c: Command, limit: Duration) -> bool {
    let mut child = c.spawn().unwrap();
    let t = Instant::now();
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s.success();
        }
        if t.elapsed() > limit {
            let _ = child.kill();
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `openssl s_client` summary line(s), e.g. "Negotiated TLS1.3 group: X25519MLKEM768".
fn s_client(env: &Env, port: u16, extra: &[&str]) -> String {
    let out = Command::new(&env.openssl)
        .args([
            "s_client",
            "-connect",
            &format!("localhost:{port}"),
            "-servername",
            "localhost",
            "-brief",
        ])
        .args([
            "-CAfile",
            &env.p("ca.pem"),
            "-cert",
            &env.p("cli-pq.pem"),
            "-key",
            &env.p("cli-pq.key"),
        ])
        .args(extra)
        .stdin(Stdio::null())
        .env_remove("OPENSSL_CONF")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout)
}

// ---------------------------------------------------------------- rumqtt side

fn pq_verification() -> WebPkiSupportedAlgorithms {
    type Mapping = (
        SignatureScheme,
        &'static [&'static dyn SignatureVerificationAlgorithm],
    );
    let pq = [
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
    ];
    let base = aws_lc_rs::default_provider().signature_verification_algorithms;
    let mapping: Vec<Mapping> = base
        .mapping
        .iter()
        .filter(|(s, _)| pq.contains(s))
        .copied()
        .collect();
    let all: Vec<&'static dyn SignatureVerificationAlgorithm> = mapping
        .iter()
        .flat_map(|(_, a)| a.iter().copied())
        .collect();
    WebPkiSupportedAlgorithms {
        all: Box::leak(all.into_boxed_slice()),
        mapping: Box::leak(mapping.into_boxed_slice()),
    }
}

/// rustls client config with OpenSSL-made credentials.
fn rustls_client(env: &Env, cert: &str, pq_kx: bool, pq_auth: bool) -> ClientConfig {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = if pq_kx {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![aws_lc_rs::kx_group::X25519]
    };
    if pq_auth {
        p.signature_verification_algorithms = pq_verification();
    }
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(env.p("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(env.p(&format!("{cert}.pem")))
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_file(env.p(&format!("{cert}.key")))
        .expect("rustls reads OpenSSL key");
    ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .expect("rustls accepts OpenSSL cert + key")
}

fn rumqttc_v4(
    env: &Env,
    port: u16,
    cert: &str,
    pq_kx: bool,
    pq_auth: bool,
    id: &str,
) -> (AsyncClient, EventLoop) {
    let mut o = MqttOptions::new(id, "localhost", port);
    o.set_max_packet_size(64 * 1024, 64 * 1024);
    o.set_transport(Transport::tls_with_config(
        rustls_client(env, cert, pq_kx, pq_auth).into(),
    ));
    AsyncClient::new(o, 64)
}

async fn connack(ev: &mut EventLoop) -> Result<(), String> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ev.poll()).await {
            Ok(Ok(Event::Incoming(Packet::ConnAck(_)))) => return Ok(()),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timeout".into()),
        }
    }
}

/// Drive the event loop until the broker acknowledges the subscription.
async fn suback(ev: &mut EventLoop) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::Incoming(Packet::SubAck(_))) = ev.poll().await {
                return;
            }
        }
    })
    .await
    .expect("no SUBACK");
}

async fn next_publish(ev: &mut EventLoop, secs: u64) -> Option<(String, Vec<u8>)> {
    tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            if let Ok(Event::Incoming(Packet::Publish(p))) = ev.poll().await {
                return (p.topic, p.payload.to_vec());
            }
        }
    })
    .await
    .ok()
}

const ROUTER: &str =
    "id = 0\n[router]\nid = 0\nmax_connections = 100\nmax_outgoing_packet_count = 200\n\
                      max_segment_size = 104857600\nmax_segment_count = 10\n";

fn rumqttd_listener(
    env: &Env,
    section: &str,
    port: u16,
    tls: Option<(&str, &str, &str)>,
) -> String {
    let mut s = format!(
        "[{section}]\nname = \"{section}\"\nlisten = \"127.0.0.1:{port}\"\nnext_connection_delay_ms = 1\n\
         [{section}.connections]\nconnection_timeout_ms = 60000\nmax_payload_size = 65536\n\
         max_inflight_count = 100\ndynamic_filters = true\n"
    );
    if let Some((cert, kx, sigs)) = tls {
        s += &format!(
            "[{section}.tls]\ncapath = '{}'\ncertpath = '{}'\nkeypath = '{}'\nkey_exchange = \"{kx}\"\nsignatures = \"{sigs}\"\n",
            env.p("ca.pem"),
            env.p(&format!("{cert}.pem")),
            env.p(&format!("{cert}.key"))
        );
    }
    s
}

fn rumqttd(toml: String, port: u16) {
    let cfg: rumqttd::Config = config::Config::builder()
        .add_source(config::File::from_str(&toml, config::FileFormat::Toml))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    std::thread::spawn(move || rumqttd::Broker::new(cfg).start().unwrap());
    wait_port(port);
}

#[derive(Default, Debug, PartialEq)]
struct Confusion {
    tp: u32,
    tn: u32,
    fp: u32,
    fn_: u32,
}
impl Confusion {
    fn record(&mut self, expect: bool, got: bool) {
        match (expect, got) {
            (true, true) => self.tp += 1,
            (false, false) => self.tn += 1,
            (false, true) => self.fp += 1,
            (true, false) => self.fn_ += 1,
        }
    }
    fn mcc(&self) -> f64 {
        let (tp, tn, fp, fn_) = (
            self.tp as f64,
            self.tn as f64,
            self.fp as f64,
            self.fn_ as f64,
        );
        let d = ((tp + fp) * (tp + fn_) * (tn + fp) * (tn + fn_)).sqrt();
        if d == 0.0 {
            0.0
        } else {
            (tp * tn - fp * fn_) / d
        }
    }
}

// ---------------------------------------------------------------- the test

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rumqtt_interoperates_with_mosquitto_post_quantum() {
    let Some(env) = Env::get() else {
        println!("SKIP: set MOSQUITTO_PREFIX and OPENSSL_BIN (see pq-envelope/interop/build-mosquitto.sh)");
        return;
    };
    make_pki(&env);

    // Mosquitto brokers.
    let (m_pq, m_def, m_ec, m_bridge) = (free_port(), free_port(), free_port(), free_port());
    let _m1 = mosquitto(
        &env,
        "m-pq",
        &mosq_tls_listener(&env, m_pq, "srv-pq"),
        Some("pq.cnf"),
        m_pq,
    );
    let _m2 = mosquitto(
        &env,
        "m-default",
        &mosq_tls_listener(&env, m_def, "srv-pq"),
        None,
        m_def,
    );
    let _m3 = mosquitto(
        &env,
        "m-ecdsa",
        &mosq_tls_listener(&env, m_ec, "srv-ec"),
        None,
        m_ec,
    );

    // rumqttd brokers with OpenSSL-made ML-DSA credentials.
    let (r_pq, r_pq5, r_def) = (free_port(), free_port(), free_port());
    rumqttd(
        format!(
            "{ROUTER}{}{}",
            rumqttd_listener(
                &env,
                "v4.0",
                r_pq,
                Some(("srv-pq", "post-quantum-only", "post-quantum-only"))
            ),
            rumqttd_listener(
                &env,
                "v5.0",
                r_pq5,
                Some(("srv-pq", "post-quantum-only", "post-quantum-only"))
            )
        ),
        r_pq,
    );
    rumqttd(
        format!(
            "{ROUTER}{}",
            rumqttd_listener(&env, "v4.0", r_def, Some(("srv-pq", "default", "default")))
        ),
        r_def,
    );

    // 1. Who negotiates what (openssl s_client as an independent observer).
    let obs = [
        ("rumqttd post-quantum-only", r_pq, s_client(&env, r_pq, &[])),
        ("mosquitto + pq.cnf", m_pq, s_client(&env, m_pq, &[])),
        (
            "mosquitto default OpenSSL 3.6",
            m_def,
            s_client(&env, m_def, &[]),
        ),
    ];
    for (name, _, out) in &obs {
        let line: Vec<&str> = out
            .lines()
            .filter(|l| {
                l.contains("group")
                    || l.contains("Signature type")
                    || l.contains("Requested Signature")
            })
            .collect();
        println!("[s_client] {name}: {line:?}");
        assert!(
            out.contains("Negotiated TLS1.3 group: X25519MLKEM768"),
            "{name}: {out}"
        );
        assert!(out.contains("Signature type: mldsa65"), "{name}: {out}");
    }
    // A handshake completed iff the peer chain was verified (TLS 1.3 alerts end it before).
    let established = |out: &str| out.contains("Verification: OK");
    let classical_to_rumqttd = s_client(&env, r_pq, &["-groups", "X25519"]);
    println!(
        "[s_client] classical X25519 -> rumqttd post-quantum-only: established={}",
        established(&classical_to_rumqttd)
    );
    assert!(
        !established(&classical_to_rumqttd),
        "{classical_to_rumqttd}"
    );
    let classical_to_mosq = s_client(&env, m_pq, &["-groups", "X25519"]);
    println!(
        "[s_client] classical X25519 -> mosquitto + pq.cnf: established={}",
        established(&classical_to_mosq)
    );
    assert!(!established(&classical_to_mosq), "{classical_to_mosq}");
    let classical_to_default = s_client(&env, m_def, &["-groups", "X25519"]);
    println!(
        "[s_client] classical X25519 -> mosquitto default: established={}",
        established(&classical_to_default)
    );
    assert!(
        established(&classical_to_default)
            && classical_to_default.contains("Peer Temp Key: X25519"),
        "{classical_to_default}"
    );

    // 2. Connection-policy matrix, both directions.
    let mut c = Confusion::default();
    let mut log = Vec::new();
    // rumqttc -> Mosquitto
    let rc_cases: [(&str, u16, &str, bool, bool, bool); 8] = [
        (
            "rumqttc PQ kx + ML-DSA cert -> mosquitto pq.cnf",
            m_pq,
            "cli-pq",
            true,
            true,
            true,
        ),
        (
            "rumqttc classical kx -> mosquitto pq.cnf",
            m_pq,
            "cli-pq",
            false,
            false,
            false,
        ),
        (
            "rumqttc ECDSA client cert -> mosquitto pq.cnf (sigalgs)",
            m_pq,
            "cli-ec",
            true,
            false,
            false,
        ),
        (
            "rumqttc classical kx -> mosquitto default",
            m_def,
            "cli-pq",
            false,
            false,
            true,
        ),
        (
            "rumqttc ECDSA client cert -> mosquitto default",
            m_def,
            "cli-ec",
            true,
            false,
            true,
        ),
        (
            "rumqttc PQ-auth -> mosquitto ECDSA server",
            m_ec,
            "cli-pq",
            true,
            true,
            false,
        ),
        (
            "rumqttc classical verification -> mosquitto ECDSA server",
            m_ec,
            "cli-pq",
            true,
            false,
            true,
        ),
        (
            "rumqttc PQ kx + PQ-auth -> mosquitto default",
            m_def,
            "cli-pq",
            true,
            true,
            true,
        ),
    ];
    for (i, (name, port, cert, pq_kx, pq_auth, expect)) in rc_cases.into_iter().enumerate() {
        let (_cl, mut ev) = rumqttc_v4(&env, port, cert, pq_kx, pq_auth, &format!("rc-{i}"));
        let r = connack(&mut ev).await;
        log.push(format!("{name}: {r:?}"));
        c.record(expect, r.is_ok());
    }
    // Mosquitto clients -> rumqttd
    // rumqttd [v4] listeners speak MQTT 3.1.1, [v5] listeners MQTT 5.
    let mp_cases: [(&str, u16, &str, &str, &str, bool); 7] = [
        (
            "mosquitto_pub ML-DSA (pq.cnf) -> rumqttd post-quantum-only",
            r_pq,
            "cli-pq",
            "pq.cnf",
            "mqttv311",
            true,
        ),
        (
            "mosquitto_pub classical kx -> rumqttd post-quantum-only",
            r_pq,
            "cli-pq",
            "classical.cnf",
            "mqttv311",
            false,
        ),
        (
            "mosquitto_pub ECDSA cert -> rumqttd post-quantum-only",
            r_pq,
            "cli-ec",
            "classical.cnf",
            "mqttv311",
            false,
        ),
        (
            "mosquitto_pub classical kx -> rumqttd default",
            r_def,
            "cli-pq",
            "classical.cnf",
            "mqttv311",
            true,
        ),
        (
            "mosquitto_pub ECDSA cert -> rumqttd default",
            r_def,
            "cli-ec",
            "classical.cnf",
            "mqttv311",
            true,
        ),
        (
            "mosquitto_pub ML-DSA (pq.cnf) -> rumqttd default",
            r_def,
            "cli-pq",
            "pq.cnf",
            "mqttv311",
            true,
        ),
        (
            "mosquitto_pub MQTT 5 ML-DSA (pq.cnf) -> rumqttd [v5] post-quantum-only",
            r_pq5,
            "cli-pq",
            "pq.cnf",
            "mqttv5",
            true,
        ),
    ];
    for (name, port, cert, ossl, version, expect) in mp_cases {
        let r = mosquitto_pub(&env, port, cert, ossl, "interop/probe", "x", version);
        log.push(format!(
            "{name}: {}",
            if r { "connected" } else { "refused" }
        ));
        c.record(expect, r);
    }
    for l in &log {
        println!("[policy] {l}");
    }
    println!("[policy] confusion = {c:?}, MCC = {:.4}", c.mcc());
    assert_eq!(
        c,
        Confusion {
            tp: 10,
            tn: 5,
            fp: 0,
            fn_: 0
        }
    );

    // 3. Data both ways.
    // mosquitto_pub -> rumqttd -> rumqttc
    let (sub, mut sub_ev) = rumqttc_v4(&env, r_pq, "cli-pq", true, true, "rumqttd-sub");
    connack(&mut sub_ev).await.unwrap();
    sub.subscribe("site/+/alarm", QoS::AtLeastOnce)
        .await
        .unwrap();
    suback(&mut sub_ev).await;
    assert!(mosquitto_pub(
        &env,
        r_pq,
        "cli-pq",
        "pq.cnf",
        "site/rig-07/alarm",
        "gas-high",
        "mqttv311"
    ));
    let got = next_publish(&mut sub_ev, 5)
        .await
        .expect("rumqttd delivered mosquitto_pub message");
    println!("[data] mosquitto_pub -> rumqttd -> rumqttc: {got:?}");
    assert_eq!(got, ("site/rig-07/alarm".to_string(), b"gas-high".to_vec()));

    // rumqttc -> Mosquitto -> mosquitto_sub
    let mut ms = Command::new(env.bin("mosquitto_sub"));
    ms.args([
        "-h",
        "localhost",
        "-p",
        &m_pq.to_string(),
        "-V",
        "5",
        "-q",
        "1",
        "-C",
        "1",
        "-W",
        "10",
        "-t",
        "ops/#",
    ])
    .args([
        "--cafile",
        &env.p("ca.pem"),
        "--cert",
        &env.p("cli-pq.pem"),
        "--key",
        &env.p("cli-pq.key"),
    ])
    .env("OPENSSL_CONF", env.dir.join("pq.cnf"))
    .stdout(Stdio::piped());
    let ms = ms.spawn().unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (pc, mut pev) = rumqttc_v4(&env, m_pq, "cli-pq", true, true, "mosq-pub");
    connack(&mut pev).await.unwrap();
    tokio::spawn(async move { while pev.poll().await.is_ok() {} });
    pc.publish("ops/shift", QoS::AtLeastOnce, false, "handover-ok")
        .await
        .unwrap();
    let out = ms.wait_with_output().unwrap();
    println!(
        "[data] rumqttc -> mosquitto -> mosquitto_sub: {:?}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "handover-ok");

    // 4. Layer 2 through Mosquitto (MQTT 5): envelope + user properties, session mode with
    //    a retained group handshake and a late joiner.
    let ops = RecipientKeys::generate().unwrap();
    let ops_pub = ops.public().unwrap();
    let mut cam = Sender::generate("edge-cam-01").unwrap();
    let mut opener = Opener::new(ops);
    opener.trust("edge-cam-01", cam.public_key_der().unwrap());
    let v5 = |cert: &str, id: &str| {
        let mut o = rumqttc::v5::MqttOptions::new(id, "localhost", m_pq);
        o.set_max_packet_size(Some(64 * 1024));
        o.set_transport(Transport::tls_with_config(
            rustls_client(&env, cert, true, true).into(),
        ));
        rumqttc::v5::AsyncClient::new(o, 64)
    };
    use rumqttc::v5::mqttbytes::v5::{Packet as P5, PublishProperties};
    use rumqttc::v5::mqttbytes::QoS as Q5;
    use rumqttc::v5::Event as E5;
    async fn v5_connack(ev: &mut rumqttc::v5::EventLoop) {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ev.poll())
                .await
                .expect("v5 timeout")
            {
                Ok(E5::Incoming(P5::ConnAck(_))) => return,
                Ok(_) => {}
                Err(e) => panic!("v5 connect: {e}"),
            }
        }
    }
    async fn v5_next(ev: &mut rumqttc::v5::EventLoop) -> (String, Vec<u8>, Vec<(String, String)>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(E5::Incoming(P5::Publish(p))) = ev.poll().await {
                    let props = p.properties.map(|x| x.user_properties).unwrap_or_default();
                    return (
                        String::from_utf8(p.topic.to_vec()).unwrap(),
                        p.payload.to_vec(),
                        props,
                    );
                }
            }
        })
        .await
        .expect("v5 delivery timeout")
    }
    let (p5, mut p5ev) = v5("cli-pq", "v5-pub");
    v5_connack(&mut p5ev).await;
    tokio::spawn(async move { while p5ev.poll().await.is_ok() {} });
    let (s5, mut s5ev) = v5("cli-pq", "v5-sub");
    v5_connack(&mut s5ev).await;
    s5.subscribe("vg360/#", Q5::AtLeastOnce).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let env1 = cam
        .seal(&ops_pub, "vg360/site1/telemetry", b"{\"ppe\":true}")
        .unwrap();
    let props = user_properties(&env1).unwrap();
    p5.publish_with_properties(
        "vg360/site1/telemetry",
        Q5::AtLeastOnce,
        false,
        env1.clone(),
        PublishProperties {
            user_properties: props.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let (t, payload, got_props) = v5_next(&mut s5ev).await;
    assert_eq!(payload, env1, "mosquitto must not alter the HPKE envelope");
    assert_eq!(
        got_props, props,
        "mosquitto must forward MQTT 5 user properties"
    );
    let (sender, _, pt) = opener
        .open_with_properties(&t, &payload, &got_props)
        .unwrap();
    println!(
        "[layer2] HPKE envelope via mosquitto: {} bytes, props {:?}, opened from {sender}: {:?}",
        payload.len(),
        got_props.len(),
        String::from_utf8_lossy(&pt)
    );

    // Session mode: retained handshake + frames, then a late joiner.
    let members: Vec<RecipientKeys> = (0..2).map(|_| RecipientKeys::generate().unwrap()).collect();
    let pubs: Vec<_> = members.iter().map(|k| k.public().unwrap()).collect();
    let cfg = SessionConfig {
        compression: Compression::Zstd { level: 3 },
        ..Default::default()
    };
    let signer = Sender::generate("edge-cam-02").unwrap();
    let spk = signer.public_key_der().unwrap();
    let mut tx = SessionSender::new(signer, &pubs, 1, cfg.clone()).unwrap();
    let hs = tx.handshake().unwrap();
    p5.publish("pq/hs/edge-cam-02", Q5::AtLeastOnce, true, hs.clone())
        .await
        .unwrap();
    let last = tx
        .seal("vg360/site1/frames", b"{\"frame\":42,\"helmet\":true}")
        .unwrap();
    p5.publish("vg360/site1/frames", Q5::AtLeastOnce, true, last.clone())
        .await
        .unwrap();
    let _ = v5_next(&mut s5ev).await; // early subscriber sees the frame; not needed further
    let mut late = SessionOpener::new(members.into_iter().next().unwrap(), cfg).unwrap();
    late.trust("edge-cam-02", spk);
    let (l5, mut l5ev) = v5("cli-pq", "v5-late");
    v5_connack(&mut l5ev).await;
    l5.subscribe("pq/hs/+", Q5::AtLeastOnce).await.unwrap();
    let (_, hs_got, _) = v5_next(&mut l5ev).await;
    assert_eq!(hs_got, hs);
    assert_eq!(late.accept_handshake(&hs_got).unwrap().members, 2);
    l5.subscribe("vg360/site1/frames", Q5::AtLeastOnce)
        .await
        .unwrap();
    let (t, f, _) = v5_next(&mut l5ev).await;
    let opened = late.open(&t, &f).unwrap();
    println!(
        "[layer2] session frame via mosquitto (retained, late joiner): {} bytes -> {:?}",
        f.len(),
        String::from_utf8_lossy(&opened.plaintext)
    );
    assert_eq!(late.open(&t, &f).unwrap_err(), Reject::Replay);

    // 5. Bridges.
    // rumqttd bridge -> Mosquitto (pq.cnf): mosquitto_pub on Mosquitto arrives at rumqttd.
    let a_port = free_port();
    rumqttd(
        format!(
            "{ROUTER}{}[bridge]\nname = \"to-mosquitto\"\naddr = \"localhost:{m_pq}\"\nqos = 1\nsub_path = \"remote/#\"\n\
             reconnection_delay = 1\nping_delay = 10\n[bridge.connections]\nconnection_timeout_ms = 60000\n\
             max_payload_size = 65536\nmax_inflight_count = 100\ndynamic_filters = true\n\
             [bridge.transport.tls]\nca = '{}'\nkey_exchange = \"post-quantum-only\"\nsignatures = \"post-quantum-only\"\n\
             [bridge.transport.tls.client_auth]\ncerts = '{}'\nkey = '{}'\n",
            rumqttd_listener(&env, "v4.0", a_port, None),
            env.p("ca.pem"),
            env.p("cli-pq.pem"),
            env.p("cli-pq.key")
        ),
        a_port,
    );
    let (bs, mut bsev) = AsyncClient::new(MqttOptions::new("bridge-sub", "127.0.0.1", a_port), 10);
    connack(&mut bsev).await.unwrap();
    bs.subscribe("remote/#", QoS::AtLeastOnce).await.unwrap();
    suback(&mut bsev).await;
    let mut got = None;
    for _ in 0..20 {
        assert!(mosquitto_pub(
            &env,
            m_pq,
            "cli-pq",
            "pq.cnf",
            "remote/rig-07/flare",
            "lit",
            "mqttv5"
        ));
        if let Some(m) = next_publish(&mut bsev, 1).await {
            got = Some(m);
            break;
        }
    }
    println!("[bridge] mosquitto -> rumqttd bridge (PQ-only, ML-DSA mTLS): {got:?}");
    assert_eq!(
        got,
        Some(("remote/rig-07/flare".to_string(), b"lit".to_vec()))
    );

    // Mosquitto bridge (pq.cnf) -> rumqttd post-quantum-only.
    let _mb = mosquitto(
        &env,
        "m-bridge",
        &format!(
            "listener {m_bridge} 127.0.0.1\nallow_anonymous true\n\
             connection to-rumqttd\naddress 127.0.0.1:{r_pq}\ntopic fleet/# out 1\n\
             bridge_protocol_version mqttv311\ntry_private false\nbridge_cafile {}\nbridge_certfile {}\nbridge_keyfile {}\n\
             bridge_tls_version tlsv1.3\nbridge_insecure false\ncleansession true\nrestart_timeout 1\n",
            env.p("ca.pem"),
            env.p("cli-pq.pem"),
            env.p("cli-pq.key")
        ),
        Some("pq.cnf"),
        m_bridge,
    );
    sub.subscribe("fleet/#", QoS::AtLeastOnce).await.unwrap();
    suback(&mut sub_ev).await;
    let mut got = None;
    for _ in 0..20 {
        let mut c = Command::new(env.bin("mosquitto_pub"));
        c.args([
            "-h",
            "127.0.0.1",
            "-p",
            &m_bridge.to_string(),
            "-q",
            "1",
            "-t",
            "fleet/cam-9/status",
            "-m",
            "online",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        assert!(run_with_timeout(c, Duration::from_secs(5)));
        if let Some(m) = next_publish(&mut sub_ev, 1).await {
            got = Some(m);
            break;
        }
    }
    println!("[bridge] mosquitto bridge (pq.cnf) -> rumqttd post-quantum-only: {got:?}");
    if got.is_none() {
        let log = std::fs::read_to_string(env.dir.join("m-bridge.log")).unwrap_or_default();
        let tail: Vec<&str> = log.lines().rev().take(25).collect();
        println!(
            "[bridge] m-bridge.log (last lines, newest first):\n{}",
            tail.join("\n")
        );
    }
    assert_eq!(
        got,
        Some(("fleet/cam-9/status".to_string(), b"online".to_vec()))
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}
