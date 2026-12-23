# Fabric library API

`moq-fabric` is a C++ library for a Media Over QUIC relay fabric. An application such as LAPS implements MoQ and calls this API to forward names, subscribes, and objects between relays. The library speaks the fabric protocol over QUIC. It does not open a MoQ session.

The public headers are:

- `include/moq/fabric/peer_manager.h`
- `include/moq/fabric/types.h`

Everything below is in namespace `moq::fabric`. The wire format is described in [relay-protocol.md](relay-protocol.md).

## Contents

- [Linking](#linking)
- [Lifetime and threads](#lifetime-and-threads)
- [Configuration](#configuration)
- [Peers and metrics](#peers-and-metrics)
- [Names and hashes](#names-and-hashes)
- [Announcements](#announcements)
- [Subscribes](#subscribes)
- [Objects](#objects)
- [Node channels](#node-channels)
- [Delegate](#delegate)
- [Two relays, one object](#two-relays-one-object)
- [Examples](#examples)
- [Errors](#errors)
- [Certificates and keys](#certificates-and-keys)

## Linking

The library target is `moq::fabric`. It requires C++20. Public dependencies are picoquic and spdlog.

```cmake
target_link_libraries(my_relay PRIVATE moq::fabric)
target_compile_features(my_relay PRIVATE cxx_std_20)
```

```cpp
#include <moq/fabric/peer_manager.h>
```

A standalone build fetches picoquic, and picoquic fetches picotls. OpenSSL is the TLS backend:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Pass certificate and key paths in configuration. Do not embed that material in source. The integration tests generate a short-lived certificate for the test process and delete it afterward.

## Lifetime and threads

`PeerManager` owns the QUIC listener, outbound sessions, and forwarding tables. It is neither copyable nor movable.

```cpp
moq::fabric::PeerManager peers(config);
```

Construction starts the listener and dials every peer in `Config::peers`. Destruction stops the reconnect thread, drops sessions, and shuts down the endpoint.

`SetDelegate` registers the callback target. The library does not own it.

```cpp
peers.SetDelegate(&app);
// ...
peers.SetDelegate(nullptr);
```

Call `SetDelegate(nullptr)` before the delegate is destroyed. A callback that has already started may still finish, so destroy the `PeerManager` before the delegate object. A practical order is: clear the delegate, destroy the manager, then destroy the delegate.

`PeerManager` methods are called from the application thread. `Delegate` methods run on peering threads. `examples/producer.cc` calls `SendData` from `OnPeerSubscribe` and keeps sending while a subscriber remains. Protect any state the callback shares with other threads. Do not destroy the manager or the delegate from inside a callback.

Announcements and subscribes made before a session is up are stored and sent when that session finishes its handshake.

## Configuration

```cpp
struct Config {
    std::string node_id;
    NodeType node_type{ NodeType::kEdge };
    std::uint64_t node_metric{ kDefaultNodeMetric };
    uint16_t listen_port{ 33434 };
    std::vector<std::pair<std::string, uint16_t>> peers;

    std::string tls_cert_filename;
    std::string tls_key_filename;

    uint32_t object_ttl_ms{ 5000 };
    uint64_t check_interval_ms{ 5000 };
    uint32_t init_queue_size{ 5000 };
    bool debug{ false };

    std::shared_ptr<spdlog::logger> logger;
};
```

| Field | Meaning |
| --- | --- |
| `node_id` | Application label for this node. It is advertised as the contact string. The numeric node id is `std::hash<std::string>{}(node_id)`, returned by `LocalNodeId()`. Give every node a distinct string. This string is not parsed as the `<high>:<low>` form in the protocol note. |
| `node_type` | `NodeType::kVia`, `kEdge` (default), or `kStub`. |
| `node_metric` | Cost advertised for this node. Default `kDefaultNodeMetric` (`100`). A peering session uses its own metric on that session when the session value is greater. Lower path sums are preferred. The value is fixed when `PeerManager` is constructed. |
| `listen_port` | UDP port for inbound peering. Default `33434`. |
| `peers` | Outbound peers as `(host, port)`. An empty list means this node only accepts connections. |
| `tls_cert_filename` | Path to the certificate file presented by this node. |
| `tls_key_filename` | Path to the matching private key file. |
| `object_ttl_ms` | TTL, in milliseconds, attached when a subgroup stream is finished. `SendData` takes its own TTL. Default `5000`. |
| `check_interval_ms` | How often disconnected outbound peers are dialed again. Values below `2000` are raised to `2000`. Default `5000`. |
| `init_queue_size` | Accepted on `Config` and not read by the current library. |
| `debug` | When true, peer sessions log extra subscriber-node-set detail. |
| `logger` | spdlog logger. When empty, the library creates or reuses a color stderr logger named `moq-fabric-` plus `node_id`. |

`NodeType` values:

| Enumerator | Value | Role |
| --- | --- | --- |
| `kVia` | 0 | Forwards between relays. |
| `kEdge` | 1 | Relay that also has clients. |
| `kStub` | 2 | Stub edge. |

QUIC connections use the ALPN `moq-fabric-xx`. `xx` goes up by one with each change that breaks the wire format. Relays with different ALPNs do not connect. See [Transport](relay-protocol.md#transport). The transport does not configure a trust anchor, so the peer certificate is not validated. Relays with different certificates can still connect. Each node still presents the certificate loaded from `tls_cert_filename`.

```cpp
moq::fabric::Config config;
config.node_id = "edge-sea-1";
config.node_type = moq::fabric::NodeType::kEdge;
config.node_metric = moq::fabric::kDefaultNodeMetric;
config.listen_port = 33440;
config.peers = { { "10.1.2.3", 33434 } };
config.tls_cert_filename = "/etc/moq/cert.pem";
config.tls_key_filename = "/etc/moq/key.pem";
config.logger = spdlog::stdout_color_mt("edge-sea-1");
config.logger->set_level(spdlog::level::info);

moq::fabric::PeerManager peers(config);
```

## Peers and metrics

```cpp
inline constexpr std::uint64_t kDefaultNodeMetric = 100;

std::uint64_t LocalNodeId() const;
std::string FormatNodeId(std::uint64_t id);

std::vector<PeerSnapshot> Peers();

PeerAdminResult AddPeer(const std::string& host,
                        std::uint16_t port,
                        std::optional<std::uint64_t> metric = std::nullopt);
PeerAdminResult RemovePeer(const std::string& host, std::uint16_t port);
PeerAdminResult SetPeerMetric(const std::string& host, std::uint16_t port, std::uint64_t metric);
PeerAdminResult RestartPeer(const std::string& host, std::uint16_t port);
```

`LocalNodeId()` is the numeric id assigned at startup. It does not change later. `FormatNodeId` prints a numeric id as `high.high:low.low`, four 16-bit fields of that value. `FormatNodeId(peers.LocalNodeId())` prints the hash of `node_id` in that form. The `node_id` string remains the contact label.

`Config::peers` is dialed during construction. Those sessions advertise `node_metric`. `AddPeer`, `RemovePeer`, `RestartPeer`, and `SetPeerMetric` change the peer set and the per-session cost after startup. They run on the application thread, the same as the other `PeerManager` methods.

An address is a host and a port. Brackets around an IPv6 host are removed before the address is stored. A hostname and an address that resolve to the same host match. Result text for an IPv6 host uses `[host]:port`.

```cpp
struct PeerAdminResult {
    bool ok{ false };
    std::string host;
    std::uint16_t port{ 0 };
    std::optional<std::uint64_t> metric;
    std::string action;
    std::string message;
};
```

| Field | Meaning |
| --- | --- |
| `ok` | True when the call applied. |
| `host`, `port` | Address after brackets are removed. |
| `metric` | Session metric carried by the call. Empty for `RemovePeer` and `RestartPeer`. |
| `action` | `added`, `removed`, `metric`, or `restarted` when `ok` is true. Empty when the call does not apply. |
| `message` | Text also written to the peering log. |

| Call | What it does |
| --- | --- |
| `AddPeer` | Dials `host:port`. An address that is already dialed leaves `ok` false and sets `message` to `duplicate peer <host>:<port>`. An accepted session from that host stays up, the address is remembered, and this node dials it if that inbound session closes. A `metric` argument is stored on the accepted session. Success sets `action` to `added`. The message is `Added peer <host>:<port>`, or `Added peer <host>:<port> but it is already accepted as inbound`. |
| `RemovePeer` | Disconnects the matching sessions (see below). Forwarding state for those sessions is dropped. A missing address leaves `ok` false and sets `message` to `peer <host>:<port> does not exist`. Success sets `action` to `removed` and `message` to `Removed peer <host>:<port>`. A remembered inbound dial to that host and port is forgotten. A delegate callback that removes the peer whose connection it runs on, while another call is restarting or removing that peer, leaves `ok` false and sets `message` to `peer <host>:<port> is being restarted or removed by another call`. |
| `SetPeerMetric` | Stores `metric` on the matching sessions. The session value is written into this node's advertisements on that session when it is greater than `node_metric`. When the advertised cost changes, best paths are recomputed and the new cost is advertised again. An address with no session and no remembered inbound dial uses the same does-not-exist message. A remembered address keeps the new metric for the later dial. Success sets `action` to `metric` and `message` to `Set peer <host>:<port> metric to <metric>`. |
| `RestartPeer` | Drops the matching connections and their forwarding state. A dialed peer is connected again. An accepted peer is disconnected, and a remembered address is dialed after that inbound session closes. Success sets `action` to `restarted`. `message` is one sentence per matching session, joined by `. `. A session that is already down contributes `Peer <host>:<port> is not connected`. A dialed restart contributes `Restarted peer <host>:<port>`. An accepted restart contributes `Disconnected peer <host>:<port> because it was accepted as inbound`. A session that another call removed first contributes `Peer <host>:<port> was removed by another call`. In a delegate callback that runs on that session's connection, a session that another call is restarting or removing contributes `Peer <host>:<port> is being restarted or removed by another call`. |

`RemovePeer`, `SetPeerMetric`, and `RestartPeer` act on the sessions whose address in `Peers()` is that host and port. That is the dialed session at a listen port, or an accepted session at the peer's source port. When no session has that exact address, they act on every session accepted from that host, since an accepted session does not carry the peer's listen port. A dialed session at that host and another port is left alone.

A host that does not resolve is logged, left disconnected, and dialed again on the reconnect interval. These four calls do not throw for a duplicate, a missing address, or a resolve failure.

```cpp
const auto added = peers.AddPeer("10.1.2.3", 33434, /*metric=*/150);
if (added.ok) {
    // added.action == "added"
}

peers.SetPeerMetric("10.1.2.3", 33434, 200);
peers.RestartPeer("10.1.2.3", 33434);
peers.RemovePeer("10.1.2.3", 33434);
```

### Path cost

For each remote node, the forwarding table keeps the peer session with the best path. A candidate replaces the current choice when it is better on the first of these tests:

1. Lower sum of metrics. The sum is the advertised node metric plus each hop, plus the amount by which the next-hop session metric exceeds the node metric.
2. Equal sums, and fewer hops.
3. Equal sums and hop counts, and a lower total smoothed RTT.

Equal metric, hop count, and RTT leave the current peer in place. When a better peer is chosen, objects already on an open subgroup stream stay on the previous peer until that stream ends. A new stream and a datagram use the new peer.

### Peer snapshot

`Peers()` returns a copy of every accepted session and every session this node dialed, including the latest smoothed RTT. The copy is safe to read after the call returns.

```cpp
enum class PeerOrigin : std::uint8_t { kAccepted = 0, kDialed };
enum class PeerLinkStatus : std::uint8_t { kConnecting = 0, kConnected, kDisconnected };

struct PeerSnapshot {
    std::uint64_t session_id{ 0 };
    PeerOrigin origin{ PeerOrigin::kAccepted };
    PeerLinkStatus status{ PeerLinkStatus::kConnecting };
    std::string host;
    std::uint16_t port{ 0 };
    bool identified{ false };
    std::uint64_t node_id{ 0 };
    std::string contact;
    NodeType node_type{ NodeType::kEdge };
    std::uint64_t srtt_us{ 0 };
    std::uint64_t metric{ 0 };
    std::uint64_t node_metric{ 0 };
    std::uint64_t connect_time_us{ 0 };
    std::uint64_t subscribe_tracks{ 0 };
    std::uint64_t publishes{ 0 };
    std::uint64_t active_streams{ 0 };
};
```

| Field | Meaning |
| --- | --- |
| `session_id` | QUIC connection id. The same value passed to `OnPeerUp` and `OnPeerDown`. Zero when the session has no connection. |
| `origin` | `PeerOrigin::kAccepted` when this node accepted the connection. `kDialed` when this node opened it. |
| `status` | `PeerLinkStatus::kConnecting`, `kConnected`, or `kDisconnected`. |
| `host`, `port` | Remote address of the session. |
| `identified` | True after the peering handshake has supplied the remote contact string. `node_id`, `contact`, and `node_type` are filled then. |
| `srtt_us` | Smoothed RTT in microseconds. Zero when the connection has no sample yet. |
| `metric` | Session metric from `AddPeer` or `SetPeerMetric`. Zero when neither call set one. |
| `node_metric` | Metric written into this node's advertisements on this session. |
| `connect_time_us` | Unix time in microseconds when the current attempt became connected. Zero while the session is connecting or disconnected. |
| `subscribe_tracks` | Tracks this relay is forwarding to the peer because of a subscribe. |
| `publishes` | Tracks arriving from the peer that this relay is forwarding onward. |
| `active_streams` | QUIC streams currently open on the session: the control stream, object streams received from the peer, and object streams this relay has opened toward the peer. |

```cpp
for (const auto& peer : peers.Peers()) {
    if (peer.status != moq::fabric::PeerLinkStatus::kConnected || !peer.identified) {
        continue;
    }

    const auto remote = moq::fabric::FormatNodeId(peer.node_id);
    // remote, peer.contact, peer.srtt_us, peer.node_metric,
    // peer.subscribe_tracks, peer.publishes, peer.active_streams
}
```

## Names and hashes

A track name has the same shape as a MoQ full track name: an ordered list of namespace tuples, then a name. Bytes are opaque. A namespace-only announcement leaves `name` empty.

`scope_id` names one MOQT scope, a domain in which track names are unique. Two scopes can use the same namespace and name for two different tracks. A scope keeps its announcements, subscribes, and objects to itself. A namespace prefix matches only inside one scope. The default is scope 0.

```cpp
struct ScopeId {
    std::uint64_t value{ 0 };
    constexpr ScopeId() = default;
    constexpr explicit ScopeId(std::uint64_t id);
};

struct TrackName {
    std::vector<std::vector<uint8_t>> name_space;
    std::vector<uint8_t> name;
    ScopeId scope_id;
};
```

`ScopeId` converts from an integer only when written out, as in `ScopeId{ 7 }`, and it does not convert back. A scope therefore cannot land in a hash or group parameter by mistake. Read `value` to log or store it.

```cpp
moq::fabric::TrackName MakeTrack(std::string_view name_space, std::string_view track)
{
    moq::fabric::TrackName name;
    name.name_space.push_back({ name_space.begin(), name_space.end() });
    name.name.assign(track.begin(), track.end());
    return name;
}

const auto camera = MakeTrack("demo", "camera-1");
const auto track_hash = moq::fabric::PeerManager::HashTrack(camera);
```

`HashTrack` is the full-name hash used by `SendData`, `Unsubscribe`, `HasSubscribers`, and the delegate. It does not include `scope_id`, so those calls and callbacks also carry the scope. The namespace hash is CityHash64 of the first tuple. Each following value is CityHash64 of the previous hash, written as 8 big-endian bytes, followed by the next tuple. An empty namespace hashes as CityHash64 of zero bytes. The name hash is CityHash64 of the name bytes. An empty name hashes as CityHash64 of zero bytes. Those two values are then combined. A namespace of one tuple is CityHash64 of that tuple, which matches LAPS with libquicr. Call `HashTrack` rather than recomputing it.

A namespace may contain more than one tuple. Order is significant.

```cpp
moq::fabric::TrackName conference;
conference.name_space.push_back({ 'r', 'o', 'o', 'm' });
conference.name_space.push_back({ 's', 't', 'a', 'g', 'e' });
conference.name = { 'v', 'i', 'd', 'e', 'o' };
```

## Announcements

```cpp
void Announce(const TrackName& name, Announcement kind, Encoding encoding);
void Withdraw(const TrackName& name, Announcement kind);
```

`Announcement::kTrack` advertises one track. `Announcement::kNamespace` advertises a namespace that may cover many tracks. `Encoding` is the MoQT draft of that publish: `kMoqt16`, `kMoqt18`, `kMoqt22`, or `kMoqt23`. A publisher has one encoding. A later announce of the same name from this node does not replace it. `Withdraw` sends the encoding stored with the publish.

```cpp
peers.Announce(camera, moq::fabric::Announcement::kTrack, moq::fabric::Encoding::kMoqt18);

moq::fabric::TrackName room;
room.name_space.push_back({ 'd', 'e', 'm', 'o' });
peers.Announce(room, moq::fabric::Announcement::kNamespace, moq::fabric::Encoding::kMoqt18);

peers.Withdraw(camera, moq::fabric::Announcement::kTrack);
```

Use the same `Announcement` value on withdraw that was used on the original announce. Objects for the publish are encoded with the announced draft.

When this node announces, every remote subscribe whose namespace is a prefix of the announced namespace (or the other way around) is reported again through `Delegate::OnPeerSubscribe`. Tuple hashes are compared in order. A shorter namespace matches when every tuple it has equals the other namespace.

Peers learn the announcement through `Delegate::OnPeerTrack` or `Delegate::OnPeerNamespace`.

```cpp
std::vector<std::uint64_t> OriginNodes(const TrackName& name);
```

`OriginNodes` returns the numeric ids of the other nodes that announced `name` as a track. When none did, it returns the nodes that announced the longest namespace covering it, down to the empty namespace. A track announced with an empty name covers only itself. This node is never included, and the result is empty when no other node announced either. Pass an id to [`CreateNodeChannel`](#node-channels) to reach a publisher directly, for a request that a subscribe does not carry.

## Subscribes

```cpp
struct SubscribeParams {
    uint8_t priority{ 0 };
    uint64_t delivery_timeout_ms{ 0 };
    uint64_t expires_ms{ 0 };
    uint8_t forward{ 1 };
    std::optional<uint64_t> new_group_request_id;
};

void Subscribe(const TrackName& name, const SubscribeParams& params);
void UpdateSubscribe(const TrackName& name, const SubscribeParams& params);
void Unsubscribe(ScopeId scope_id, std::uint64_t track_hash);
bool HasSubscribers(ScopeId scope_id, std::uint64_t track_hash) const;
```

| Field | Meaning |
| --- | --- |
| `priority` | Forwarded to peers and used as the QUIC priority of a new object stream. |
| `delivery_timeout_ms` | Delivery timeout in milliseconds. `0` leaves it unset. |
| `expires_ms` | Subscribe lifetime in milliseconds. `0` leaves it unset. |
| `forward` | Non-zero asks peers to forward objects. Zero pauses forwarding. Default `1`. |
| `new_group_request_id` | Set only when the subscriber is asking for a new group. |

```cpp
moq::fabric::SubscribeParams params;
params.priority = 10;
params.delivery_timeout_ms = 1000;
params.forward = 1;

peers.Subscribe(camera, params);
```

`Subscribe` records interest for this node and advertises it to current peers. Later sessions receive it during handshake sync. The local delegate is not called for a subscribe this node originates. The peer that can publish the name receives `Delegate::OnPeerSubscribe`.

Call `Subscribe` once per track. Change parameters with `UpdateSubscribe`. `UpdateSubscribe` does nothing when this node has no subscribe for that name.

```cpp
params.priority = 20;
params.new_group_request_id = 7;
peers.UpdateSubscribe(camera, params);
```

`Unsubscribe` withdraws this node's subscribe. It does nothing when this node has no subscribe for that scope and hash.

```cpp
peers.Unsubscribe(camera.scope_id, moq::fabric::PeerManager::HashTrack(camera));
```

`HasSubscribers` is true when the forwarding table still has at least one peer path for that scope and full-name hash. A local `Subscribe` does not make it true. It becomes true on the node that is asked to publish, after a remote subscribe has been attached to a peer.

```cpp
if (peers.HasSubscribers(camera.scope_id, track_hash)) {
    // At least one peer still wants objects for this track.
}
```

## Objects

```cpp
enum class DataType : uint8_t {
    kDatagram = 0,
    kExistingStream,
    kNewStream,
    kControlSignaling,
    kFetchNewStream,
    kFetchExistingStream,
    kAppData,   // Node channel data. The data type is further signaled in the app data stream.
};

void SendData(ScopeId scope_id,
              std::uint64_t track_hash,
              uint8_t priority,
              uint32_t ttl_ms,
              DataType type,
              uint64_t group_id,
              uint64_t subgroup_id,
              std::shared_ptr<const std::vector<uint8_t>> data);

void EndSubgroup(ScopeId scope_id,
                 std::uint64_t track_hash,
                 uint64_t group_id,
                 uint64_t subgroup_id,
                 bool reset = false);
```

`SendData` fans the object out to every peer subscribed to `track_hash` in `scope_id`. With no subscribers the call does nothing. `data` must be non-null. The bytes are the object payload. The library adds the fabric header.

`SendData` acts on three types:

| Type | Transport | Stream rule |
| --- | --- | --- |
| `kDatagram` | One unreliable datagram. | `group_id` and `subgroup_id` are not used. |
| `kNewStream` | Reliable unidirectional stream. | Opens the stream for `(group_id, subgroup_id)` when that pair has none. |
| `kExistingStream` | Bytes on the stream already opened for that pair. | Dropped until a `kNewStream` has created the stream. |

`kControlSignaling`, `kFetchNewStream`, `kFetchExistingStream`, and `kAppData` are channel types. `SendData` ignores them. They are used with [node channels](#node-channels).

`priority` is the QUIC priority of a stream created by `kNewStream`. `ttl_ms` is the object time to live in milliseconds, carried on the fabric header.

A subgroup is one QUIC stream. The first object on a `(group_id, subgroup_id)` pair uses `kNewStream`. Later objects on that pair use `kExistingStream`. A new group or subgroup starts another stream. `EndSubgroup` finishes that stream. `reset == false` sends FIN after bytes already queued. `reset == true` resets the stream.

Datagram:

```cpp
auto payload = std::make_shared<std::vector<uint8_t>>(
    std::vector<uint8_t>{ 'p', 'e', 'e', 'r' });

peers.SendData(camera.scope_id,
               track_hash,
               /*priority=*/10,
               /*ttl_ms=*/1000,
               moq::fabric::DataType::kDatagram,
               /*group_id=*/0,
               /*subgroup_id=*/0,
               std::move(payload));
```

Stream, two objects, then a clean end:

```cpp
constexpr uint64_t kGroup = 1;
constexpr uint64_t kSubgroup = 0;

auto first = std::make_shared<const std::vector<uint8_t>>(std::vector<uint8_t>{ 0x01 });
auto rest = std::make_shared<const std::vector<uint8_t>>(std::vector<uint8_t>{ 0x02, 0x03 });

const auto scope = camera.scope_id;
peers.SendData(scope, track_hash, 10, 1000, moq::fabric::DataType::kNewStream, kGroup, kSubgroup, first);
peers.SendData(scope, track_hash, 10, 1000, moq::fabric::DataType::kExistingStream, kGroup, kSubgroup, rest);
peers.EndSubgroup(scope, track_hash, kGroup, kSubgroup, /*reset=*/false);
```

Reset a subgroup the receiver should discard:

```cpp
peers.EndSubgroup(scope, track_hash, kGroup, kSubgroup, /*reset=*/true);
```

The subscriber receives payload bytes in `Delegate::OnPeerData`, with the scope and full-name hash of the track. For a datagram, `is_new_stream` is false and `stream_id` is empty. For a stream object, `stream_id` is set and `is_new_stream` is true on the first object of that stream. The node assigns `stream_id` when the first object arrives. It is unique across all peering sessions and is not the peer's QUIC stream id, so the application does not need to know which peer the stream came from. `OnPeerStreamClosed` follows with the same `stream_id` when the stream ends. `reset` is true when the peer reset it, and when the ingress session is purged before the stream closes.

## Node channels

A node channel is a node-to-node unidirectional channel. It carries bytes from this node to one other node, the one named by `node_id`. That can be any node reachable in the moq-fabric, directly peered or several relays away. Use a channel to set up control or data forwarding to a specific node. A track reaches every subscriber. A channel reaches one node.

```cpp
enum class NodeChannelStatus : uint8_t {
    kOk = 0,
    kErrorNoRoute,
    kErrorInvalidDataType,
    kErrorNotFound,
    kErrorTtlUnsupported,
};

struct NodeChannelResult {
    NodeChannelStatus status{ NodeChannelStatus::kOk };
    std::uint64_t channel_id{ 0 };
};

NodeChannelResult CreateNodeChannel(std::uint64_t node_id, DataType type, uint8_t priority, uint32_t ttl_ms);
NodeChannelStatus CloseNodeChannel(std::uint64_t channel_id, bool reset = false);
NodeChannelStatus SendToNodeChannel(std::uint64_t channel_id, std::shared_ptr<const std::vector<uint8_t>> data);
```

Each channel is one dedicated QUIC stream. The fabric sends it like a `SendData` object with a new stream. Its subscriber node set has one entry, the target `node_id`, and the relays on the path forward it with their normal object forwarding. A channel has no scope ID, track hash, group ID, or subgroup ID, and no subscribe is needed on either end. Channels use streams only. There is no datagram form.

| Parameter | Meaning |
| --- | --- |
| `node_id` | Numeric id of the target node. This is `LocalNodeId()` on that node, and `PeerSnapshot::node_id` for a direct peer. |
| `type` | Data type of the channel: `kAppData`, `kControlSignaling`, `kFetchNewStream`, or `kFetchExistingStream`. The receiver gets it with the bytes. With `kAppData`, the application signals its own data type inside the stream. |
| `priority` | QUIC stream priority of the channel. Every relay on the path opens its stream at this priority. |
| `ttl_ms` | Time allowed to transmit each `SendToNodeChannel` call. If bytes are still not transmitted when the TTL runs out, the channel is closed with a reset. `0` disables the limit. |

`CreateNodeChannel` returns a `channel_id`. This id is local to the node. It is the only handle for the channel, and it is unique among the channel and stream ids on that node. An application can open many channels, to the same node or to different nodes. Each channel is a separate stream. The stream is opened at once, before the first `SendToNodeChannel`.

`SendToNodeChannel` queues bytes on the channel. The fabric adds no framing between calls, so the application frames its own messages. Bytes from successive calls arrive in order. `CloseNodeChannel` on the sender finishes the stream after queued bytes when `reset` is false. When `reset` is true, it resets the stream.

| Status | When |
| --- | --- |
| `kOk` | The call applied. |
| `kErrorNoRoute` | `CreateNodeChannel` found no peering session that reaches `node_id`, or `node_id` is this node. Node reachability is learned shortly after the sessions come up, so an early call can retry. |
| `kErrorInvalidDataType` | `type` is `kDatagram`, `kNewStream`, or `kExistingStream`. |
| `kErrorNotFound` | No open channel has that id. The channel was closed by this node, or it was already closed by the remote side, by its TTL, or by a lost session. |
| `kErrorTtlUnsupported` | `CreateNodeChannel` got a nonzero `ttl_ms`, but moq-fabric was built against a picoquic without `picoquic_internal.h`, so it cannot tell how much of the stream was sent. Pass `0`. |

The target node receives the bytes in `Delegate::OnPeerChannelData`. That node assigns its own `channel_id` for the inbound channel. `is_new_channel` is true on the first callback, which can have empty `data` when the sender has not written yet. `source_node_id` is the node that created the channel, so the receiver can open a channel back to it.

The receiver can call `CloseNodeChannel` with its inbound `channel_id` to ask the sender to stop. That works from any `OnPeerChannelData` call, including the first one, so the receiver can reject a channel by its first bytes. Bytes that arrive after the close are not delivered. A stop sending travels back through each relay to the sender, which resets the channel and receives `OnPeerChannelClosed` with `reset` true. `reset` is not used on the receiving side.

`Delegate::OnPeerChannelClosed` reports a channel that ended without this node calling `CloseNodeChannel` for it:

- On the receiver: the sender finished the channel (`reset` false), reset it, or the path was lost (`reset` true).
- On the sender: the receiver or a relay stopped the channel, the peering session carrying it went down, or data was not transmitted within `ttl_ms` (`reset` true in each case).

After a channel closes, its id returns `kErrorNotFound`.

```cpp
const auto target = remote_node_id;   // for example, PeerSnapshot::node_id or a source_node_id learned earlier

const auto opened = peers.CreateNodeChannel(target, moq::fabric::DataType::kAppData, /*priority=*/4, /*ttl_ms=*/500);
if (opened.status == moq::fabric::NodeChannelStatus::kOk) {
    auto hello = std::make_shared<const std::vector<uint8_t>>(std::vector<uint8_t>{ 'h', 'i' });
    peers.SendToNodeChannel(opened.channel_id, hello);
    peers.CloseNodeChannel(opened.channel_id);   // finish after queued bytes
}
```

```cpp
void OnPeerChannelData(std::uint64_t source_node_id,
                       std::uint64_t channel_id,
                       moq::fabric::DataType type,
                       bool is_new_channel,
                       std::shared_ptr<const std::vector<uint8_t>> data) override
{
    handle_channel_bytes(source_node_id, channel_id, type, is_new_channel, *data);
}

void OnPeerChannelClosed(std::uint64_t node_id, std::uint64_t channel_id, bool reset) override
{
    forget_channel(node_id, channel_id, reset);
}
```

The sender enforces the TTL. It compares the bytes the QUIC stream has transmitted at least once against the end of each `SendToNodeChannel` call. Relays carry `ttl_ms` in the channel header but do not apply it. TTL checks stop once the sender calls `CloseNodeChannel`. The transmitted offset is read from `picoquic_internal.h`. When moq-fabric is built against an installed picoquic that does not ship that header, `CreateNodeChannel` with a nonzero `ttl_ms` returns `kErrorTtlUnsupported`.

The TTL covers the first hop only. It reads the sender's own connection, so it does not see bytes that a relay further on holds or drops.

When the best path to the target changes, an open channel stays on its current path until it closes. A new channel uses the new path.

## Delegate

```cpp
class Delegate {
  public:
    virtual ~Delegate() = default;

    virtual void OnPeerSubscribe(const TrackName& name,
                             std::uint64_t track_hash,
                             const SubscribeParams& params);

    virtual void OnPeerUnsubscribe(ScopeId scope_id, std::uint64_t track_hash, bool subscribers_remain);

    virtual void OnPeerNamespace(ScopeId scope_id,
                                 const std::vector<std::vector<uint8_t>>& name_space,
                                 Encoding encoding,
                                 bool withdrawn);
    virtual void OnPeerTrack(const TrackName& name, Encoding encoding, bool withdrawn);

    virtual void OnPeerData(ScopeId scope_id,
                            std::uint64_t track_hash,
                            bool is_new_stream,
                            std::optional<std::uint64_t> stream_id,
                            std::shared_ptr<const std::vector<uint8_t>> data);

    virtual void OnPeerStreamClosed(ScopeId scope_id,
                                    std::uint64_t track_hash,
                                    std::uint64_t stream_id,
                                    bool reset);

    virtual void OnPeerChannelData(std::uint64_t source_node_id,
                                   std::uint64_t channel_id,
                                   DataType type,
                                   bool is_new_channel,
                                   std::shared_ptr<const std::vector<uint8_t>> data);

    virtual void OnPeerChannelClosed(std::uint64_t node_id, std::uint64_t channel_id, bool reset);

    virtual void OnPeerUp(std::uint64_t session_id);
    virtual void OnPeerDown(std::uint64_t session_id);
};
```

Every method has an empty default. Override the ones the application handles.

Callbacks report every scope. An application that serves one scope checks `scope_id` or `name.scope_id`.

| Callback | When it runs |
| --- | --- |
| `OnPeerSubscribe` | A peer subscribed to `name`. Pass `name.scope_id` and `track_hash` to `SendData` and `HasSubscribers`. Also runs when a local announce matches a subscribe already known. |
| `OnPeerUnsubscribe` | That peered subscribe was withdrawn. `subscribers_remain` is true when some other peer still wants the track. |
| `OnPeerNamespace` | A peer announced or withdrew a namespace. `encoding` is the publisher's MoQT draft. `withdrawn` is true on withdraw. |
| `OnPeerTrack` | A peer announced or withdrew one track. `encoding` is the publisher's MoQT draft. |
| `OnPeerData` | Object bytes for a name this node subscribed to. `stream_id` is a local id that identifies the ingress stream on its own. |
| `OnPeerStreamClosed` | The stream with that `stream_id` ended: the peer closed or reset it, or the ingress session was purged. |
| `OnPeerChannelData` | Bytes on a node channel that `source_node_id` opened toward this node. `channel_id` is a local id. `is_new_channel` is true on the first callback. See [Node channels](#node-channels). |
| `OnPeerChannelClosed` | A node channel ended without this node closing it. `node_id` is the other end. On the receiver, `reset` is false when the sender finished the channel. On the sender, the remote side stopped the channel, the session was lost, or the TTL ran out, and `reset` is true. |
| `OnPeerUp` | An outbound or accepted session finished its handshake. `session_id` identifies that QUIC connection. |
| `OnPeerDown` | That session disconnected. Subscriptions learned only through it are withdrawn. Called once per connection, after its `OnPeerUp` and with the same `session_id`. A connection that fails before its handshake can report `OnPeerDown` without `OnPeerUp`. |

`OnPeerData` is delivered only for a scope and full-name hash this node has subscribed to.

```cpp
class RelayApp : public moq::fabric::Delegate {
  public:
    explicit RelayApp(moq::fabric::PeerManager& peers)
      : peers_(peers)
    {
    }

    void OnPeerSubscribe(const moq::fabric::TrackName& name,
                         std::uint64_t track_hash,
                         const moq::fabric::SubscribeParams& params) override
    {
        if (!publishes(name.scope_id, track_hash)) {
            return;
        }

        auto payload = std::make_shared<std::vector<uint8_t>>(current_object(name.scope_id, track_hash));
        peers_.SendData(name.scope_id,
                        track_hash,
                        params.priority,
                        1000,
                        moq::fabric::DataType::kDatagram,
                        0,
                        0,
                        std::move(payload));
    }

    void OnPeerUnsubscribe(moq::fabric::ScopeId scope_id, std::uint64_t track_hash, bool subscribers_remain) override
    {
        if (!subscribers_remain) {
            stop_publishing(scope_id, track_hash);
        }
    }

    void OnPeerData(moq::fabric::ScopeId scope_id,
                    std::uint64_t track_hash,
                    bool is_new_stream,
                    std::optional<std::uint64_t> stream_id,
                    std::shared_ptr<const std::vector<uint8_t>> data) override
    {
        deliver_to_local_subscriber(scope_id, track_hash, is_new_stream, stream_id, data);
    }

    void OnPeerUp(std::uint64_t session_id) override { note_session(session_id, true); }
    void OnPeerDown(std::uint64_t session_id) override { note_session(session_id, false); }

  private:
    moq::fabric::PeerManager& peers_;

    bool publishes(moq::fabric::ScopeId, std::uint64_t) const;
    std::vector<uint8_t> current_object(moq::fabric::ScopeId, std::uint64_t) const;
    void stop_publishing(moq::fabric::ScopeId, std::uint64_t);
    void deliver_to_local_subscriber(moq::fabric::ScopeId,
                                     std::uint64_t,
                                     bool,
                                     std::optional<std::uint64_t>,
                                     const std::shared_ptr<const std::vector<uint8_t>>&);
    void note_session(std::uint64_t, bool);
};
```

`publishes`, `current_object`, and the other helpers stand for the application's own MoQ session. This library does not call them.

## Two relays, one object

This is the flow covered by `test/fabric_integration.cc`. One process runs the relay nodes. They announce, subscribe, and exchange datagrams. No MoQ session is opened. The same file also covers a three-relay chain whose middle node is a via, and a stub that dials an edge while a second edge dials that same parent.

```cpp
moq::fabric::TrackName DemoTrack()
{
    moq::fabric::TrackName name;
    const std::string name_space = "demo";
    const std::string track = "object";
    name.name_space.push_back({ name_space.begin(), name_space.end() });
    name.name.assign(track.begin(), track.end());
    return name;
}

class Publisher : public moq::fabric::Delegate {
  public:
    explicit Publisher(moq::fabric::PeerManager& peers)
      : peers_(peers)
      , track_hash_(moq::fabric::PeerManager::HashTrack(DemoTrack()))
    {
    }

    void OnPeerSubscribe(const moq::fabric::TrackName& name,
                         std::uint64_t track_hash,
                         const moq::fabric::SubscribeParams&) override
    {
        if (name.scope_id != moq::fabric::ScopeId{} || track_hash != track_hash_) {
            return;
        }

        auto payload = std::make_shared<std::vector<uint8_t>>(
            std::vector<uint8_t>{ 'p', 'e', 'e', 'r' });
        peers_.SendData(name.scope_id, track_hash, 10, 1000, moq::fabric::DataType::kDatagram, 1, 0, std::move(payload));
    }

  private:
    moq::fabric::PeerManager& peers_;
    std::uint64_t track_hash_;
};

moq::fabric::Config PublisherConfig(const std::string& cert, const std::string& key)
{
    moq::fabric::Config config;
    config.node_id = "1:1";
    config.node_type = moq::fabric::NodeType::kEdge;
    config.listen_port = 33440;
    config.tls_cert_filename = cert;
    config.tls_key_filename = key;
    return config;
}

moq::fabric::Config SubscriberConfig(const std::string& cert, const std::string& key)
{
    moq::fabric::Config config;
    config.node_id = "1:2";
    config.node_type = moq::fabric::NodeType::kEdge;
    config.listen_port = 33441;
    config.peers = { { "127.0.0.1", 33440 } };
    config.tls_cert_filename = cert;
    config.tls_key_filename = key;
    return config;
}

void Run(const std::string& cert, const std::string& key)
{
    const auto track = DemoTrack();

    moq::fabric::PeerManager publisher_node(PublisherConfig(cert, key));
    Publisher publisher(publisher_node);
    publisher_node.SetDelegate(&publisher);
    publisher_node.Announce(track, moq::fabric::Announcement::kTrack, moq::fabric::Encoding::kMoqt18);

    moq::fabric::PeerManager subscriber_node(SubscriberConfig(cert, key));
    Subscriber subscriber; // implements OnPeerData and waits for the four bytes
    subscriber_node.SetDelegate(&subscriber);

    moq::fabric::SubscribeParams params;
    params.priority = 10;
    params.delivery_timeout_ms = 1000;
    params.forward = 1;
    subscriber_node.Subscribe(track, params);

    subscriber.WaitForObject();

    publisher_node.SetDelegate(nullptr);
    subscriber_node.SetDelegate(nullptr);
}
```

`node_id` values `"1:1"` and `"1:2"` are labels. They are hashed as strings. They are not decoded as a 32-bit high and low pair.

Sequence:

1. The publisher listens on UDP `33440` and announces `demo/object`.
2. The subscriber dials `127.0.0.1:33440`.
3. After the handshake, each side calls `OnPeerUp`.
4. The subscriber's subscribe is sent. The publisher's `OnPeerSubscribe` runs and calls `SendData`.
5. The subscriber's `OnPeerData` receives `{ 'p', 'e', 'e', 'r' }`.

The integration cases live in `moq_fabric_test`:

- two edge relays peer and exchange a publish, a subscribe, and one datagram in each direction
- three relays in a chain, the middle one a via, exchange publishes and subscribes in both directions
- a stub dials an edge, a second edge dials that parent, and the stub and the far edge exchange publishes and subscribes
- two scopes publish the same name through a via, and each subscriber receives only its own scope's objects
- node channels cross a via and finish, run side by side to one node, are stopped by the receiver, and are reset by their TTL

```sh
cmake --build build --target moq_fabric_test
ctest --test-dir build -R "relays" --output-on-failure
```

## Examples

[examples.md](examples.md) is the guide for the three binaries and a walkthrough of the API calls each one makes.

`moq_fabric_relay` forwards announces, subscribes, and objects. `--type` selects `edge`, `via`, or `stub`. `moq_fabric_producer` dials a relay as a stub, announces one track, and calls `SendData` from `OnPeerSubscribe`. `moq_fabric_subscriber` dials a relay as a stub, calls `Subscribe`, and prints bytes from `OnPeerData`.

Pass certificate and key paths. `make cert` writes a development pair under `build/`. The programs read that pair from disk. They reject an expired, not-yet-valid, weak, or MD5/SHA-1 certificate. A self-signed P-256 certificate signed with SHA-256 is reported and accepted for these local examples.

## Errors

`PeerManager`'s constructor throws `std::runtime_error` when the QUIC context cannot be created, the network thread cannot start, or the listen port cannot be bound. A missing or unreadable certificate or key produces `Failed to create picoquic context; check the certificate and key files`. A port already in use produces `picoquic network thread failed to bind`.

An outbound host that does not resolve is logged as `Failed to connect to peer`, left disconnected, and dialed again on `check_interval_ms`. `AddPeer` still returns `ok == true` for that address. `AddPeer`, `RemovePeer`, `SetPeerMetric`, and `RestartPeer` leave `ok` false for a duplicate or a missing address and put the reason in `message`.

```cpp
try {
    moq::fabric::PeerManager peers(config);
    peers.SetDelegate(&app);
} catch (const std::exception& ex) {
    // Construction failed. The manager was not created.
}
```

`Subscribe`, `Announce`, `SendData`, `EndSubgroup`, and the peer admin calls do not throw for "no peer" or "no subscriber". Announce, subscribe, and send update local state or do nothing until a session and a subscribe exist. Admin calls report that outcome in `PeerAdminResult`.

The node channel calls do not throw. They return a `NodeChannelStatus`.

`UpdateSubscribe` and `Unsubscribe` do nothing when this node has no matching local subscribe. `SendData` with `kExistingStream` does nothing for a `(group_id, subgroup_id)` pair that has no open stream. `EndSubgroup` does nothing when that pair has no stream.

## Certificates and keys

`tls_cert_filename` and `tls_key_filename` are filesystem paths. The library loads them into picoquic and does not accept certificate bytes in `Config`. Keep the private key out of source, logs, and this document.

Before pointing a deployment at a certificate file, inspect it:

```sh
openssl x509 -text -noout -in /path/to/cert.pem
```

Check these properties:

- Validity: `notBefore` is in the past and `notAfter` is in the future.
- Public key: RSA at least 2048 bits, or ECDSA on P-256 or a stronger curve.
- Signature: a SHA-2 algorithm. MD5 and SHA-1 signatures are not acceptable.
- Issuer: a self-signed certificate is only appropriate for development, tests, or an internal deployment where every peer is configured to expect it.

The private key file must match that certificate and must be readable only by the relay process.
