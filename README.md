# moq-fabric

[![Ubuntu](https://img.shields.io/github/actions/workflow/status/Quicr/moq-fabric/ubuntu.yml?branch=main&label=Ubuntu)](https://github.com/Quicr/moq-fabric/actions/workflows/ubuntu.yml)
[![MacOS](https://img.shields.io/github/actions/workflow/status/Quicr/moq-fabric/macos.yml?branch=main&label=MacOS)](https://github.com/Quicr/moq-fabric/actions/workflows/macos.yml)
[![Windows](https://img.shields.io/github/actions/workflow/status/Quicr/moq-fabric/windows.yml?branch=main&label=Windows)](https://github.com/Quicr/moq-fabric/actions/workflows/windows.yml)

C++ library for a Media Over QUIC relay fabric. Relays use it to peer with each other over QUIC and forward track names, subscribes, and objects. The library implements the fabric protocol. It does not implement Media Over QUIC (MoQ). An application such as [LAPS](https://github.com/Quicr/laps) implements MoQ and uses this library.

## Documentation

- [API](docs/api.md) — `PeerManager`, `Delegate`, peer admin, and session stats
- [Examples](docs/examples.md) — `moq_fabric_relay`, `moq_fabric_producer`, `moq_fabric_subscriber`, and `moq_fabric_peer`, and how each one uses the API
- [Fabric protocol](docs/relay-protocol.md) — relay-to-relay wire protocol

## API

`moq::fabric::PeerManager` is the entry point.

Methods the application calls:

- `Announce` / `Withdraw` advertise a track or a namespace
- `Subscribe` / `UpdateSubscribe` / `Unsubscribe` express interest
- `SendData` / `EndSubgroup` forward objects
- `HasSubscribers` reports whether any peer still wants a track
- `HashTrack` returns the full-name hash used by the calls above. Those calls also take the scope ID that `TrackName::scope_id` names.
- `AddPeer` / `RemovePeer` / `RestartPeer` dial, drop, or reconnect a peer after startup
- `SetPeerMetric` sets the cost advertised on one peering session when that cost is above `Config::node_metric` (default `100`)
- `Peers` returns each accepted and dialed session, including smoothed RTT, metrics, subscribe and publish counts, and open streams
- `LocalNodeId` is the numeric id assigned from `node_id` at startup. `FormatNodeId` prints it as `high.high:low.low`

`moq::fabric::Delegate` is the callback interface. The library invokes it when a peer subscribes, withdraws,
announces, delivers an object, or connects and disconnects. LAPS implements the delegate and translates
those events into MoQ.

## Build

Standalone. CMake fetches picoquic, and picoquic fetches picotls. OpenSSL is required for the TLS backend:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

`test/fabric_integration.cc` runs relays in one process. Two edges exchange a publish, a subscribe, and a datagram in each direction. A second case puts a via between two edges. A third case attaches a stub to an edge and exchanges with a far edge through that parent. None of them open a MoQ session.

Those tests generate a short-lived self-signed P-256 certificate, check that it is currently valid and signed with SHA-256, and delete the key when the test ends. Do not embed certificate or key material in source.

From LAPS, the library is added with CPM. A checkout at `../moq-fabric` is used when it is present.
Otherwise CPM fetches `quicr/moq-fabric`.

## Examples

[docs/examples.md](docs/examples.md) documents each binary, its flags, and the `PeerManager` calls it makes. The short form is one edge with a producer and a subscriber:

```sh
make cert
cmake --build build --target moq_fabric_relay moq_fabric_producer moq_fabric_subscriber
./build/examples/moq_fabric_relay --cert build/server-cert.pem --key build/server-key.pem --listen 33434
./build/examples/moq_fabric_producer --cert build/server-cert.pem --key build/server-key.pem --peer 127.0.0.1:33434
./build/examples/moq_fabric_subscriber --cert build/server-cert.pem --key build/server-key.pem --peer 127.0.0.1:33434
```

Two runs of `moq_fabric_peer` exchange lines both ways over node channels. Bob opens a channel to alice, and alice opens one back:

```sh
cmake --build build --target moq_fabric_peer
./build/examples/moq_fabric_peer --cert build/server-cert.pem --key build/server-key.pem --node-id alice --listen 33460
./build/examples/moq_fabric_peer --cert build/server-cert.pem --key build/server-key.pem --node-id bob --listen 33461 --peer 127.0.0.1:33460 --remote alice
```

`make cert` writes a self-signed P-256 certificate signed with SHA-256 under `build/`. The examples read those files, check validity, key strength, and signature, and accept the self-signed pair for local use. Certificate bytes stay out of source.
