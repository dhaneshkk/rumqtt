# CHANGELOG

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- MQTT 5 Session Expiry: a kept session now ends once its Session Expiry Interval has
  passed (0xFFFFFFFF = never). Expired sessions are discarded on the next connect or
  disconnect, so no timer thread is needed. A client may change the interval in DISCONNECT
  (not from 0, §3.14.2.2.2). New `LinkBuilder::session_expiry_interval()`.
- Session takeover sends DISCONNECT 0x8E (Session taken over) to the existing MQTT 5
  client before closing it (§3.1.4).
- `Protocol::is_mqtt5()` (default `false`) and `LinkBuilder::persist_session()`, so links
  can keep a session alive independently of Clean Start.
- Post-quantum authentication for rustls listeners: new `signatures` option in the `tls`
  section (`"default"` | `"post-quantum-only"`). `"post-quantum-only"` accepts only ML-DSA
  (FIPS 204) signatures for certificate chains and CertificateVerify, and refuses to start
  the listener unless the server key is ML-DSA.
- Bridge: `[bridge.transport.tls]` accepts the same `key_exchange` and `signatures`
  options for the bridge's outgoing TLS connection; with `signatures = "post-quantum-only"`
  the remote broker's chain must be ML-DSA and so must the bridge's client key.
- TLS listeners validate their TLS configuration before binding, so a misconfigured
  listener fails to start instead of accepting connections it cannot complete.
- Post-quantum TLS key exchange for rustls listeners: new `key_exchange` option in the `tls`
  section (`"default"` | `"prefer-post-quantum"` | `"post-quantum-only"`), backed by the hybrid
  `X25519MLKEM768` group (ML-KEM-768 + X25519, RFC 10024) from aws-lc-rs.
  `"post-quantum-only"` also restricts the listener to TLS 1.3.
- Debug log of the negotiated key-exchange group after each TLS handshake.

### Changed
- MQTT 3.1.1 clients no longer receive a DISCONNECT packet when the broker drops them (on a
  protocol error, say): 3.1.1 servers must not send DISCONNECT, so only MQTT 5 clients get
  one, with a reason code.
- Require `rustls >= 0.23.46` with `use-rustls` (ML-DSA signing keys and verification).
- `TlsConfig::Rustls` gains a `signatures: SignaturePolicy` field (serde default `Default`).
- `Transport::Tls` (bridge) gains `key_exchange` and `signatures` fields (serde defaults);
  `link::bridge::tls_connect` takes a `TlsPolicy` argument.
- Upgrade `tokio-rustls` to 0.26 (rustls 0.23, aws-lc-rs provider) and `rustls-webpki` to 0.103.
- `TlsConfig::Rustls` gains a `key_exchange: KeyExchange` field (serde default `Default`);
  code that builds this variant with a struct literal must add the field.
### Deprecated
### Removed
### Fixed 
- Messages were delivered at the subscription's QoS, upgrading QoS 0/1 publishes to QoS 2.
  Delivery QoS is now min(publish QoS, granted QoS) [MQTT-3.8.4-8], and QoS 0 deliveries no
  longer take a packet id or an inflight slot.
- MQTT 5 sessions: whether a session outlives the connection now follows Session Expiry
  Interval (> 0) instead of Clean Start (§3.1.2.4, §3.1.2.11.2). Previously a client
  connecting with Clean Start = 1 and an expiry lost its session at disconnect, and one
  connecting with Clean Start = 0 and no expiry kept it forever. MQTT 3.1.1 is unchanged.
- `matches()` panicked when a published topic started with a multi-byte UTF-8 character;
  any client could crash the router with such a PUBLISH while a subscription existed.
- v5 decoder: server-only packets (CONNACK, UNSUBACK, AUTH) sent by a client hit
  `unreachable!()` and panicked the connection; they are now `InvalidPacketType` errors
  (also v4).
- v5: DISCONNECT with a reason code and no properties wrote an uncounted 0x00 byte; the
  decoder also accepts the 3-byte form now (§3.14.2.2.1).
- v5: the Subscription Identifier property byte was counted twice when decoding PUBLISH and
  SUBSCRIBE, so a property after it was misread or skipped.
- v5: property decoders reject a property that straddles the declared property length.
- Bridge: SUBSCRIBE to the remote broker used packet identifier 0, which MQTT 3.1.1
  §2.3.1 / MQTT 5 §2.2.1 forbid; strict brokers such as Mosquitto closed the bridge as a
  malformed packet. It now uses a non-zero identifier (found by the Mosquitto interop test).
### Security
- The first five fixes above were found with the `broker_decode` fuzz target (`rumqttc/fuzz`);
  the first two are panics any client can trigger remotely.


---

## [rumqttd 0.20.0] - 25-10-2025

### Added
- Assign random identifier to clients connecting with empty client id.
- `Unsubscribe` with `local::LinkTx`.

### Changed
- Public re-export `Strategy` for shared subscriptions
- Public export `Server` and `LinkType` so Server can be spawned on custom (or global) tokio runtime
- Peer initiated disconnects logged as info rather than error.
- External authentication function must be async
- Update `tokio-rustls` to `0.25.0`, `rustls-webpki` to `0.102.1`, `tokio-native-tls` to `0.3.1` and
  `rust-pemfile` to `2.0.0`.
- Export `Forward` from root.

### Deprecated

### Removed

### Fixed
- MQTT keep alive interval
- Change default network keep alive interval from `Duration::ZERO` to `Duration::MAX`.
- record client id for remote link's span
- session present flag in connack
- Make write method return the number of bytes written correctly everywhere
- `ConnectionSettings` can be manually created
- Clippy error from time for toolchain >1.80.0

### Security
- Implement constant-time password comparison in authentication logic
---

## [rumqttd 0.19.0] - 12-12-2023

### Added
- Log warning if websocket config is getting ignored
- Add support for ECC keys when configuring TLS in rumqttd
- Support for external authentication with custom function

### Changed
- Console endpoint /config prints Router Config instead of returning console settings
- v4 config is optional, user can specify v4 and/or v5 config
- websocket feature is enabled by default
- console configuration is optional
- rustls client auth is featured gated behind "verify-client-cert" ( disabled by default ).

### Deprecated
- "websockets" feature is removed in favour of "websocket"

### Removed

### Fixed

### Security
- Update tungstenite and dependencies to fix [CVE](https://rustsec.org/advisories/RUSTSEC-2023-0065).

---

## [rumqttd 0.18.0] - 12-09-2023

### Added
- Will delay interval for MQTTv5 (#686)

### Changed
- Non-consuming builder pattern for constructing Connection

### Deprecated

### Removed
- Link and its implementation which were deprecated.

### Fixed
- Will Messages
- Retained Messages
- Publish properties in QoS2 publish

### Security
- Remove dependency on webpki. [CVE](https://rustsec.org/advisories/RUSTSEC-2023-0052)

---

## [rumqttd 0.17.0] - 15-08-2023

### Added
- Subscription IDs in v5 publish packets (#632)
- Shared Subscriptions with configurable strategies (#668)
- Bump dependencies to latest (#666)

### Changed

### Deprecated

### Removed

### Fixed

### Security

---

## [rumqttd 0.16.0] - 24-07-2023

### Added
- QoS2 support (#604)
- Support for Websocket connections (#633)
- LinkBuilder for constructing LinkRx/LinkTx (#659)
- Ability to configure segment size individually (#602)

### Changed

### Deprecated
- Link and its implementation, use LinkBuilder instead

### Removed

### Fixed
- Include reason code for UnsubAck in v5

### Security

---

## [rumqttd 0.15.0] - 30-05-2023

### Added
- Support for topic alias and message expiry in v5 (#616)

### Changed
- Certificate paths configured in config file are checked during startup and throws a panic if it is not valid. (#610)

### Deprecated

### Removed

### Fixed
- MQTTv5: Read the Unsubscribe package in match arms (#625)

### Security

---

## [rumqttd 0.14.0] - 31-03-2023

### Added
- `PrometheusSetting` now takes `listen` to specify listener address instead of default `127.0.0.1`. Do not use `listen` and `port` together.

### Deprecated
- `PrometheusSetting`'s `port` will be removed in favour of `listen`.

### Removed
- **Breaking:** Remove retained messages and lastwill features


## [rumqttd 0.13.0] - 08-03-2023

- No change, only version bump

## [rumqttd 0.12.7] - 04-03-2023

### Changed
- Re-design meters and alerts (#579)

## [rumqttd 0.12.6] - 14-02-2023

### Added
- Print version number with `--version` cli flag (#578)

## [rumqttd 0.12.5] - 07-02-2023

### Changed
- `structopt` is in maintainance mode, we now use `clap` instead (#571)

### Fixed
- Use `error` instead of `debug` to log message related to duplicate client_id (#572)

## [rumqttd 0.12.4] - 01-02-2023

### Fixed
- Client id with tenant prefix should be set globally (#564)

## [rumqttd 0.12.3] - 23-01-2023

### Added
- Add one way bridging support via BridgeLink (#558)

### Changed
- Restructure AlertsLink and MetersLink to support writing to Clickhouse (#557)

## [rumqttd 0.12.2] - 16-01-2023

### Added
- Add AlertLink to get alerts about router events (#538)
- Add basic username and password authentication (#553)

### Changed
- Don't allow client's with empty client_id (#546)
- Disconnect existing client on a new connection with similar client_id (#546)
- Skip client certificate verification when using native-tls because it doesn't support it (#550)


---

Old changelog entries can be found at [CHANGELOG.md](../CHANGELOG.md)
