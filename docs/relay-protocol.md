# Fabric protocol

This is the relay-to-relay protocol implemented by `moq-fabric`. Relays exchange reachability, announcements, subscribes, and objects over one QUIC session. An application such as [LAPS](https://github.com/Quicr/laps) implements Media Over QUIC and calls the library. The library does not open a MoQ session.

The application API is [api.md](api.md). Integer fields below are big-endian except the node-path record, which is copied in native byte order. `varint` is the variable-length integer in `src/fabric/uintvar.h`. A length from 0 through 63 is a single byte equal to that length.

## Contents

- [Scope](#scope)
- [Transport](#transport)
- [Node identity](#node-identity)
- [Node types](#node-types)
- [Sessions](#sessions)
- [Node information](#node-information)
- [Names and hashes](#names-and-hashes)
- [Announcements](#announcements)
- [Subscribes](#subscribes)
- [Path selection](#path-selection)
- [Subscriber node sets](#subscriber-node-sets)
- [Objects](#objects)
- [Requests](#requests)
- [Messages](#messages)
  - [Common control header](#common-control-header)
  - [Connect](#connect)
  - [Connect response](#connect-response)
  - [Node information](#node-information-1)
  - [Subscribe information](#subscribe-information)
  - [Announce information](#announce-information)
  - [Subscribe node set](#subscribe-node-set)
  - [Requests and responses](#requests-and-responses)
  - [Data header](#data-header)

## Scope

Every connected session carries control messages and objects. The session mode on the wire is `Both`.

`PeerMode` also defines information-base-only (`0`) and data-only (`1`). `Connect` always sends `Both` (`2`). The received mode is logged and does not change what the session forwards.

Via, Edge, and Stub are advertised so a peer can see the role. Forwarding of nodes, announcements, subscribes, and objects is the same for all three. A stub remains a node in the information base of every relay that hears it.

These behaviors are outside the current library:

- A separate control-plane session, or several data sessions beside one control session
- Rewriting a stub so the rest of the network sees only its parent edge
- Opening peers on demand, probing reachability, or applying an administrative policy to an advertisement
- Redirecting a client with a MoQ GOAWAY
- Carrying a raw MoQ subscribe or a raw MoQ parameter block
- Carrying MoQT parameters on `FETCH_OK` or on a track status answer
- A joining fetch. The requester turns it into a standalone range before it sends the fetch

## Transport

QUIC connections use the ALPN `moq-fabric-xx`. `xx` goes up by one with each change that breaks the wire format. It is not a release or tag version. The last row of the table is the current ALPN. The QUIC handshake fails with the TLS alert `no_application_protocol` when the dialer and the acceptor use different ALPNs. The dialer logs a warning.

| ALPN | Change |
| --- | --- |
| `moq-fabric` | Releases through 0.1.4 |
| `moq-fabric-01` | Adds the scope ID to `SUBSCRIBE_INFO`, `ANNOUNCE_INFO`, and the data headers |
| `moq-fabric-02` | Adds `TRACK_STATUS`, `TRACK_STATUS_OK`, and `REQUEST_ERROR` |
| `moq-fabric-03` | Adds `FETCH`, `FETCH_OK`, `FETCH_CANCEL`, and fetch streams |

Each node presents the certificate and key loaded from the paths in its configuration. The endpoint does not configure a trust anchor, so the peer certificate is not validated. Certificate and key bytes stay in those files.

The dialing node opens one bidirectional stream at priority 0 and sends `CONNECT` on it. The accepting node treats that bidirectional stream as the control stream and answers with `CONNECT_RESPONSE`. Later control messages use the same stream. An inbound bidirectional stream replaces the control stream the session will write.

Objects use unidirectional streams and datagrams. A bidirectional stream is control. The common control header is not placed on an object.

The transport idle timeout is 5000 milliseconds. The maximum datagram frame size offered by the endpoint is 1280 bytes. Closing a QUIC connection uses application error code 0. The protocol response codes below are only for `CONNECT_RESPONSE`. An unrecognized control type is skipped. A control message that cannot be parsed clears the control buffer for that session.

## Node identity

`Config::node_id` is a string. It is copied into node information as the contact. The numeric node id is `std::hash<std::string>{}(node_id)` and does not change after startup. Give every node a distinct string. The forwarding tables key on the numeric id.

`FormatNodeId` prints a numeric id as `high.high:low.low`, four 16-bit fields. `NodeId` can parse strings such as `1.2:1234` and `100.2:9001.2001`. Configuration does not use that parser. The contact remains the original `node_id` string.

Latitude and longitude are on the wire and are sent as `0`. Configuration has no location fields.

## Node types

| Name | Value | Advertised role |
| --- | --- | --- |
| Via | 0 | Forwards between relays |
| Edge | 1 | Relay that also has clients. This is the default |
| Stub | 2 | Stub edge |

The type is a byte in node information. It does not select a different forwarding path.

## Sessions

Either side may dial. Two relays that dial each other at the same time keep both sessions. Each session has its own control stream, its own subscriber node sets, and its own objects. There is no election that keeps a single control session.

`CONNECT` is the first control message from the dialer. `CONNECT_RESPONSE` is the first control message from the acceptor. On success the acceptor copies the dialer's node information into the session and both sides sync:

1. Node information already stored, except this node, the remote node, and any node whose path already contains the remote node. The sender appends one path hop for this session before sending.
2. Announcements whose source is not the remote node.
3. Subscribes whose source is not the remote node. Sync does not advance the subscribe sequence.

A subscribe whose source node is this node is ignored when it arrives. That drops an echo of a subscribe this node originated.

When a session disconnects, node information learned only through it is withdrawn. Subscribes whose source is no longer in the node table are withdrawn. Subscriber node sets for that session are dropped. Announcements from other nodes are removed when no session remains connected. This node's own announcements stay and are sent again on the next handshake.

## Node information

Node information describes one relay and the path the advertisement has already traveled. A direct advertisement, including `CONNECT` and `CONNECT_RESPONSE`, has an empty path.

| Field | Meaning |
| --- | --- |
| `id` | Numeric node id |
| `type` | Via, Edge, or Stub |
| `contact` | `Config::node_id` of that node |
| `longitude`, `latitude` | Present on the wire. This library sends `0` |
| `metric` | Cost of this node. Default `100`. Lower sums are preferred |
| `path` | Hops that forwarded this advertisement, in order. Empty for a direct advertisement |

Each path hop is a packed 24-byte record: node id of the relay that forwarded the advertisement (8), smoothed RTT in microseconds of the session that delivered it to that relay (8), and the metric that relay advertised on the session it is now using to forward (8). The record is copied in native byte order.

The metric written into this node's own advertisements on a session is the session metric when that value is greater than the node metric. Otherwise it is the node metric. Changing the session metric re-advertises this node and the nodes already reached through that session.

A receiver stores the advertisement under the pair `(node id, session)`. It forwards the advertisement when the selected path changes, or when the selected path is this session and the advertisement itself changed. Before forwarding, it appends a hop for itself. It does not send the advertisement to the node being described, or to a node already listed in the path.

A withdraw names the full node information. The receiver drops the path learned on that session. The withdraw is forwarded only when no other session still reaches that node. Another path is selected for subscribers that were using the withdrawn session. Objects already on an open subgroup stream stay on the previous session until that stream ends. A new stream and a datagram use the new session.

`SumMetric` is the node metric plus the metric on each hop. `SumSrtt` is the sum of the hop RTT fields. A direct advertisement has `SumSrtt` 0. The RTT of the direct session is written into the hop when this node forwards the advertisement, so the next relay sees it.

After a source node leaves the node table, subscribe sequences for that source are kept for 30 seconds. This node's own sequences are kept until the process exits. The origin also writes them next to the configured certificate, in `subscribe-seq-<node id>`, or under the system temp directory when the certificate path has no directory. The file is local state. It is not a protocol message. A version 3 file stores the scope, track hash, epoch, and sequence so a restart continues the counter. A version 2 file has no scope and loads as scope 0.

## Names and hashes

A name is an ordered list of namespace tuples, then a track name. The bytes are opaque. A namespace announcement leaves the track name empty.

Every name belongs to one scope. The scope ID is a 64-bit value that names one MOQT scope, a domain in which track names are unique. A track is identified by the pair of scope ID and full-name hash. The hashes below do not include the scope. The scope ID travels next to the hash in announcements, subscribes, and objects. A relay matches them only inside the same scope.

Hashes are CityHash64, the same function LAPS uses with libquicr.

| Hash | Input |
| --- | --- |
| Tuple | CityHash64 of that tuple's bytes |
| Namespace | CityHash64 of the first tuple. Each following value is CityHash64 of the previous hash, written as 8 big-endian bytes, followed by the next tuple. An empty namespace hashes zero bytes |
| Name | CityHash64 of the name bytes. An empty name hashes zero bytes |
| Full name | `hash_combine` of `0` with the namespace hash, then with the name hash |

`hash_combine` updates `seed` with `seed ^= value + 0x9e3779b9 + (seed << 6) + (value >> 2)`.

`PeerManager::HashTrack` returns the full-name hash. Object headers, subscribes, and the application API use that value.

Two namespaces share a prefix when they are in the same scope and every tuple hash of the shorter one equals the tuple hash at the same index in the longer one. Order matters. A local announcement reports each stored remote subscribe that shares a prefix, in either direction, through `Delegate::OnPeerSubscribe`.

## Announcements

An announcement advertises one track or one namespace. The originating node sets `source_node_id` to itself. Bit 0 of `flags` is set for a namespace and clear for a track. `encoding` is the publisher's MoQT draft: 16, 18, 22, or 23. A source keeps the first encoding stored for that name. An empty track name has the same hash as its namespace, and both announcements are delivered.

There is no sequence number. A receiver stores the announcement by scope, full-name hash, and source. The same pair is not forwarded again. A withdraw removes that pair. A withdraw for a pair that is not stored is not forwarded.

The announcement carries the namespace bytes and the name bytes, so the next relay can rebuild the name and the hashes. The full-name hash on the wire is the hash the origin computed.

A withdraw that arrives after the source node is already gone is applied to the table and is not delivered to the local delegate. An explicit withdraw from a source that is still reachable is delivered as `OnPeerTrack` or `OnPeerNamespace`.

## Subscribes

A subscribe names one track and the parameters used to forward it. The originating node sets `source_node_id` to itself.

| Field | Meaning |
| --- | --- |
| `epoch` | Names the sequence counter. This library sends `0` unless a saved counter restores another epoch |
| `seq` | Order of advertisements and withdrawals inside that epoch |
| `source_node_id` | Node that originated the subscribe |
| `scope_id` | Scope of the track |
| `namespace_hash`, `name_hash`, `fullname_hash` | The three hashes above |
| `priority` | Copied onto a new object stream as the QUIC priority |
| `delivery_timeout` | Milliseconds. `0` leaves it unset |
| `expires` | Milliseconds. `0` leaves it unset |
| `forward` | Non-zero asks the next hop to forward objects. Zero pauses forwarding |
| `new_group_request_id` | Present only when the subscriber is asking for a new group |
| namespace and name bytes | Original tuples and track name |

Only the origin increments `seq`, once per advertisement and once per withdrawal it sends. A relay that forwards the message leaves `seq` unchanged. Sync to a new session also leaves it unchanged. `65535` wraps to `0` in the same epoch.

A receiver compares sequences only when the epochs are equal. The unsigned distance `(received - stored) mod 65536` is newer for distances 1 through 32767, so `0` is newer than `65535`. An equal or older sequence is a delayed update and is ignored. A different epoch is ignored while the stored epoch is kept.

A withdrawal carries the next sequence. The receiver keeps that sequence after the subscribe entry is gone, so a delayed older advertisement cannot restore it.

While the 30-second retention interval above is running, a greater sequence in the same epoch is what cancels it. A subscribe dropped because its source left the node table can be stored again if the same sequence is advertised once the source is reachable and the withdrawal flag was not set.

The namespace bytes and the name are encoded after the fixed fields. See [Subscribe information](#subscribe-information).

## Path selection

For each remote node the forwarding table keeps one session. A candidate replaces the current session when it wins the first test below:

1. Lower cost. The cost is `SumMetric` plus, when the next-hop session metric is greater than the node metric, the difference between those two values.
2. Equal cost and fewer hops. The hop count is the path length. A direct peer has length 0.
3. Equal cost, equal hop count, and a lower `SumSrtt`.

Equal cost, hop count, and `SumSrtt` keep the session already selected. A repeated advertisement does not move streams.

When a better session is chosen, objects already on an open subgroup stream stay on the previous session until that stream ends. A datagram and a new stream use the selected session. An egress that is only finishing old streams is skipped for a datagram and for a new stream.

## Subscriber node sets

A subscriber node set (SNS) tells one session which nodes should receive the objects that follow. It is consumed by that session. It is not forwarded unchanged.

The sender allocates the SNS id. The id is a `uint32`, starts at 1, and increases by one. `0` means unset and is skipped when the counter wraps. The counter wraps after `0xFFFFFFFE` back to 1. The same id is updated when nodes are added or removed, so a stream that already carries that id stays valid.

The set is built per egress session:

- The origin groups subscriber source nodes by the session path selection chose for each source. One SNS on that session lists those sources. The full-name hash is not in the SNS. It is in the object header.
- A relay that receives an SNS looks up each listed node. It adds that node to an egress SNS on the session selected for the node, and advertises that egress SNS. If the list contains this node, objects for a track this node has subscribed to are delivered locally.
- Removing the last node withdraws the SNS id. Removing one node sends the same id with the smaller set.
- An egress that still has open streams is kept until those streams end. New streams and datagrams follow the updated set.

Objects that arrive before the SNS is known are held on the session and forwarded when the advertisement arrives. The hold ends when the session is dropped. There is no separate buffer timer.

## Objects

An object is the application payload plus a fabric header on a datagram and on the first bytes of a unidirectional stream. Later bytes on that stream have no fabric header. The payload is not a MoQ message. The library does not parse it.

`group_id` and `subgroup_id` are not on the wire. The sender uses the pair to choose which local stream to write. The next hop maps that ingress stream to one egress stream.

| `DataType` | Value | Where it is sent |
| --- | --- | --- |
| `kDatagram` | 0 | One unreliable datagram. The header is 22 bytes |
| `kExistingStream` | 1 | Bytes on a stream that already started. No header is written |
| `kNewStream` | 2 | First bytes of a new unidirectional stream. The header is 27 bytes |
| `kFetchNewStream` | 4 | First bytes of a fetch stream. The header is 19 bytes. See [Requests](#requests) |

`kControlSignaling` and `kFetchExistingStream` are enumerators and are not sent.

`ttl` is milliseconds and is carried on a new stream. `priority` is the QUIC priority of a stream this node opens.

On fan-out of a datagram or a new stream, the SNS id at byte offset 2 is replaced with the egress SNS id. The rest of the datagram, and the rest of a stream, is copied through. The local subscriber receives the payload with the fabric header removed. Local delivery matches the scope and full-name hash in the header against this node's own subscribe.

A datagram is delivered with `is_new_stream` false and no stream id. The first object on a QUIC stream is delivered with `is_new_stream` true. `session_id` is the ingress peering session, and the stream id is unique only there. `OnPeerStreamClosed` follows when that stream ends. `reset` is true when the peer reset it, and when the ingress session is purged before the stream closes.

## Requests

A request asks one node about a track, and that node answers it once. There are two kinds:

- A track status request carries the scope and name of the track. Its answer carries the group order, the track properties, and the largest location when the track has objects.
- A fetch carries the scope and name of the track, a priority, a group order, and a start and end location. Its answer, `FETCH_OK`, carries the end location and the track properties. Its objects travel on a fetch stream. The library copies the locations without interpreting them.

The requester picks the node to ask from its announcements:

1. A node that announced the track itself.
2. Otherwise, a node that announced the longest namespace that equals or prefixes the track's namespace.

Among nodes that match equally, the lowest path cost wins, using the comparison in [Path selection](#path-selection). A node does not send a request to itself. When the requester does not know such a node, it does not send the request.

Every request and response starts with a route: the destination node, the origin node, and the request id. A request goes from the requester to the publisher. The response comes back with the two node ids swapped.

A relay delivers a message whose destination is its own node. It sends any other message unchanged on the session that path selection chose for the destination. Relays do not keep state for a request. When a relay does not have a route to the destination, it answers a request with `REQUEST_ERROR` code `0x0` and drops a response. The messages do not carry a hop limit.

The requester fails a request that is still waiting for its answer:

- With code `0x2` when the answer does not arrive within `Config::request_timeout_ms`. For a fetch, the stream also has to start within that time
- With code `0x0` when the destination leaves the node table before a fetch stream has started

Error codes are MoQT REQUEST_ERROR codes. The library sends only `0x0` and `0x2` itself. The publisher's application chooses any other code.

### Fetch streams

The publisher sends a fetch's objects on one unidirectional stream. The stream starts with a fabric header that names the requester and the request id. A relay opens one egress stream on the session that path selection chose for the requester, and copies the header and the bytes onto it unchanged. A path change leaves a stream on the session it opened on. When the ingress session of a forwarded fetch stream is lost, the relay resets the egress stream. A relay without a route to the requester drops the stream. When opening the egress stream fails, the relay sends `REQUEST_ERROR` code `0x0` to the requester.

`FETCH_OK` is a separate message. The publisher sends it whenever it knows the end location: before, during, or after the stream. A relay that serves the start of a range from cache can begin the stream before it knows that location. The requester keeps a fetch until it has both `FETCH_OK` and the end of the stream. A fetch without objects is a stream that carries only the header.

`REQUEST_ERROR` ends a fetch at any point, and the publisher resets the stream if it is open. The requester drops stream bytes that arrive after the fetch has ended. It sends `FETCH_CANCEL` to the publisher when it ends a fetch first: on `CancelFetch`, on a timeout, when its fetch stream is reset, or when the session carrying the stream is lost. A fetch whose stream was reset before `FETCH_OK` still waits for its answer, and fails with code `0x2` when none comes. The publisher stops on `FETCH_CANCEL`, and also when the requester leaves the node table or the session carrying the stream is lost.

## Messages

Control messages start with the common header. The length in that header is the number of bytes after it.

### Common control header

```text
COMMON_CONTROL_HEADER {
    protocol_version(1) = 1,
    message_type(2),
    message_length(4),
}
```

The version byte stays 1 and is not checked. The ALPN number marks each wire-breaking change. See [Transport](#transport).

| Type | Name |
| --- | --- |
| 1 | `CONNECT` |
| 2 | `CONNECT_RESPONSE` |
| 3 | `DATA_OBJECT`, reserved. Objects do not use this header |
| 4 | `NODE_INFO_ADV` |
| 5 | `NODE_INFO_WD` |
| 6 | `SUBSCRIBE_INFO_ADV` |
| 7 | `SUBSCRIBE_INFO_WD` |
| 8 | `ANNOUNCE_INFO_ADV` |
| 9 | `ANNOUNCE_INFO_WD` |
| 10 | `SUBSCRIBE_NODE_SET_ADV` |
| 11 | `SUBSCRIBE_NODE_SET_WD` |
| 12 | `TRACK_STATUS` |
| 13 | `TRACK_STATUS_OK` |
| 14 | `REQUEST_ERROR` |
| 15 | `FETCH` |
| 16 | `FETCH_OK` |
| 17 | `FETCH_CANCEL` |

### Connect

```text
CONNECT {
    COMMON_CONTROL_HEADER type = 1,

    peer_mode(1) = 2,          // Both
    NODE_INFO,                 // path length 0
}
```

### Connect response

```text
CONNECT_RESPONSE {
    COMMON_CONTROL_HEADER type = 2,

    response_code(2),

    [NODE_INFO],               // present when response_code is 0
}
```

| Code | Name |
| --- | --- |
| 0 | No error. Node information follows. This is the code the library sends |
| 1 | Connect error. Node information is omitted |
| 2 | Not authorized. Node information is omitted |

On a non-zero code, the dialer closes the session and dials again on its next check. The library does not send code 1 or 2.

### Node information

`NODE_INFO` is the body of `CONNECT`, of a successful `CONNECT_RESPONSE`, and of types 4 and 5. Types 4 and 5 add the common header and use the same body. A withdraw uses type 5.

```text
NODE_INFO {
    id(8),
    type(1),                   // 0 Via, 1 Edge, 2 Stub
    contact_len(varint),
    contact(contact_len),
    longitude(8),              // IEEE-754 binary64
    latitude(8),
    metric(8),
    path(24 * hops) {
        id(8),                 // native byte order
        srtt_us(8),
        metric(8),
    },
}
```

The path is every remaining byte of the message, 24 bytes per hop. A direct advertisement has no path bytes.

### Subscribe information

Types 6 and 7 use the same body. A withdraw uses type 7.

```text
SUBSCRIBE_INFO {
    COMMON_CONTROL_HEADER,

    epoch(2),
    seq(2),
    source_node_id(8),
    scope_id(8),
    namespace_hash(8),
    name_hash(8),
    fullname_hash(8),
    priority(1),
    delivery_timeout(8),       // milliseconds
    expires(8),                // milliseconds
    forward(8),
    new_group_present(1),      // 1 when the next field is present
    [new_group_request_id(8)],
    NAME,
}
```

```text
NAME {
    tuple_count(1),
    tuples(tuple_count) {
        tuple_len(2),
        tuple(tuple_len),
    },
    name_len(2),
    name(name_len),            // omitted when name_len is 0
}
```

`tuple_count` is one byte, so a name has at most 255 tuples. Each tuple length and the name length are `uint16`.

### Announce information

Types 8 and 9 use the same body. A withdraw uses type 9. Bit 0 of `flags` is 1 for a namespace and 0 for a track. `encoding` is the draft number 16, 18, 22, or 23.

```text
ANNOUNCE_INFO {
    COMMON_CONTROL_HEADER,

    source_node_id(8),
    scope_id(8),
    fullname_hash(8),
    NAME,
    flags(1),
    encoding(1),
}
```

### Subscribe node set

```text
SUBSCRIBE_NODE_SET_ADV {
    COMMON_CONTROL_HEADER type = 10,

    id(4),
    priority(1),
    node_count(2),
    node_id(8) * node_count,
}
```

```text
SUBSCRIBE_NODE_SET_WD {
    COMMON_CONTROL_HEADER type = 11,

    id(4),
}
```

`node_id` values are the subscriber nodes that should receive the objects, not the relays to traverse. The set is ordered only by the numeric id, because the sender stores it as a set.

### Requests and responses

Every request and response body starts with `ROUTE`. See [Requests](#requests).

```text
ROUTE {
    dest_node_id(8),
    origin_node_id(8),
    request_id(8),
}
```

`TRACK_PROPERTIES` holds the publisher's MoQT track properties. The library copies them without interpreting them.

```text
TRACK_PROPERTIES {
    property_count(varint),
    properties(property_count) {
        type(varint),
        flags(1),              // bit 0 is 1 for an immutable property
        [value(varint)],       // even type
        [bytes_len(varint)],   // odd type
        [bytes(bytes_len)],    // odd type
    },
}
```

```text
TRACK_STATUS {
    COMMON_CONTROL_HEADER type = 12,

    ROUTE,
    scope_id(8),
    NAME,
}
```

```text
TRACK_STATUS_OK {
    COMMON_CONTROL_HEADER type = 13,

    ROUTE,
    group_order(1),            // 1 ascending, 2 descending
    largest_present(1),        // 1 when the next two fields are present
    [largest_group(8)],
    [largest_object(8)],
    TRACK_PROPERTIES,
}
```

```text
REQUEST_ERROR {
    COMMON_CONTROL_HEADER type = 14,

    ROUTE,
    error_code(4),             // MoQT REQUEST_ERROR code
    reason_len(2),
    reason(reason_len),
}
```

```text
FETCH {
    COMMON_CONTROL_HEADER type = 15,

    ROUTE,
    scope_id(8),
    priority(1),
    group_order(1),            // 1 ascending, 2 descending
    start_group(8),
    start_object(8),
    end_group(8),
    end_object(8),
    NAME,
}
```

```text
FETCH_OK {
    COMMON_CONTROL_HEADER type = 16,

    ROUTE,
    group_order(1),
    end_of_track(1),           // 1 when the range reaches the end of the track
    end_group(8),
    end_object(8),
    TRACK_PROPERTIES,
}
```

```text
FETCH_CANCEL {
    COMMON_CONTROL_HEADER type = 17,

    ROUTE,
}
```

### Data header

A datagram and the start of a stream begin with `header_len`, which counts every byte of the fabric header, including itself. The payload starts at that offset. There is no separate payload length. A datagram ends at the QUIC datagram. A stream continues until the peer finishes or resets it.

```text
DATA_DATAGRAM {
    header_len(1) = 22,
    type(1) = 0,
    sns_id(4),
    fullname_hash(8),
    scope_id(8),
    payload(...),
}
```

```text
DATA_NEW_STREAM {
    header_len(1) = 27,
    type(1) = 2,
    sns_id(4),
    fullname_hash(8),
    scope_id(8),
    priority(1),
    ttl(4),                    // milliseconds
    payload(...),              // first object on the stream
}
```

Later objects on that stream are payload bytes only.

```text
DATA_FETCH_STREAM {
    header_len(1) = 19,
    type(1) = 4,
    requester_node_id(8),
    request_id(8),
    priority(1),
    payload(...),
}
```

Later bytes on a fetch stream are payload only.

| Data type | Header bytes |
| --- | --- |
| Datagram | 22 |
| New stream | 27, once, at the start of the stream |
| Existing stream | 0 |
| Fetch stream | 19, once, at the start of the stream |

## Connection establishment

```mermaid
sequenceDiagram
    participant A as Dialer
    participant B as Acceptor
    A->>B: QUIC handshake, ALPN moq-fabric-03
    A->>B: Open bidirectional stream
    A->>B: CONNECT(mode=Both, node=A, path=[])
    B->>A: CONNECT_RESPONSE(code=0, node=B, path=[])
    par Information base sync
        A->>B: NODE_INFO_ADV / ANNOUNCE_INFO / SUBSCRIBE_INFO
        B->>A: NODE_INFO_ADV / ANNOUNCE_INFO / SUBSCRIBE_INFO
    end
```

After the sync, a subscribe that matches a local announcement builds an SNS on the selected session. Object datagrams and streams follow on that same QUIC connection, addressed by the SNS id in the data header.
