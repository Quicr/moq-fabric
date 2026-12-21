# Example programs

`examples/` builds four processes that speak the fabric protocol to each other. They do not open a Media Over QUIC (MoQ) session. A real application, such as LAPS, implements MoQ and uses the same `PeerManager` and `Delegate` calls these programs use.

The library reference is [api.md](api.md). The wire protocol is [relay-protocol.md](relay-protocol.md).

| Binary | Source | Role |
| --- | --- | --- |
| `moq_fabric_relay` | `examples/relay.cc` | Edge, via, or stub. Forwards announces, subscribes, and objects. |
| `moq_fabric_producer` | `examples/producer.cc` | Stub that dials a relay, announces one track, and publishes datagrams when a peer subscribes. |
| `moq_fabric_subscriber` | `examples/subscriber.cc` | Stub that dials a relay, subscribes to one track, and prints objects. |
| `moq_fabric_peer` | `examples/peer.cc` | Run twice. The two runs open a node channel to each other and exchange lines both ways, directly or through relays. |

Shared command-line parsing, certificate checks, and `Config` setup live in `examples/example_util.cc`.

## Build

```sh
cmake -S . -B build
cmake --build build --target moq_fabric_relay moq_fabric_producer moq_fabric_subscriber moq_fabric_peer
```

The binaries are `build/examples/moq_fabric_relay`, `build/examples/moq_fabric_producer`, `build/examples/moq_fabric_subscriber`, and `build/examples/moq_fabric_peer`. `make build` builds them together with the library and tests. `--help` or `-h` prints the flags for that binary.

## Certificates

Pass `--cert` and `--key`. Those are filesystem paths. The examples do not embed a certificate or a private key.

`make cert` writes a development pair under `build/`:

- `build/server-cert.pem`
- `build/server-key.pem`

That pair is a self-signed ECDSA P-256 certificate signed with SHA-256, valid for 365 days, with subject `CN=test.m10x.org`. It is for local runs of these examples. Inspect it before use:

```sh
openssl x509 -text -noout -in build/server-cert.pem
```

Each example reads the certificate before it constructs `PeerManager` and rejects the process when any of these are true:

- `notBefore` is still in the future, or `notAfter` is in the past
- the public key is RSA shorter than 2048 bits, or an EC key shorter than 256 bits
- the signature digest is MD5 or SHA-1
- the private key does not match the certificate, or the key PEM is encrypted

A self-signed certificate is printed on stderr and accepted, because `make cert` produces one for development. Do not use that certificate for a public deployment. On POSIX, a key that is readable by group or others produces a warning. Restrict it to the user running the process.

The library loads the same paths into the QUIC stack and presents that certificate. It does not configure a trust anchor, so it does not validate the peer's certificate. Two processes can share this development pair and still connect. Each process still has to be given a certificate and key to present.

## One edge, one producer, one subscriber

Run each command in its own terminal. Ctrl-C or `SIGTERM` stops that process.

```sh
./build/examples/moq_fabric_relay \
  --cert build/server-cert.pem --key build/server-key.pem \
  --listen 33434

./build/examples/moq_fabric_producer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --peer 127.0.0.1:33434

./build/examples/moq_fabric_subscriber \
  --cert build/server-cert.pem --key build/server-key.pem \
  --peer 127.0.0.1:33434
```

The producer and subscriber use the default track `demo/object`. The subscriber log shows `received hello 1`, then `hello 2`, and so on, one line a second. The producer log shows `subscriber joined` and `sent datagram group N`. The relay log shows `track announced 0:demo/object` and `subscribe 0:demo/object`. The `0:` prefix is the scope.

```mermaid
flowchart LR
  producer["producer stub"] -- dials --> edge["relay edge :33434"]
  subscriber["subscriber stub"] -- dials --> edge
```

Start the processes in any order. An announce or a subscribe made before the QUIC session is up is stored and sent when the handshake finishes. Starting the subscriber before the producer still delivers objects once the producer announces and sees the subscribe.

## An edge, a via, and the same producer and subscriber

The via dials the edge. Point the subscriber at the via. The producer can dial either relay. This layout sends the subscriber through the via:

```sh
./build/examples/moq_fabric_relay \
  --cert build/server-cert.pem --key build/server-key.pem \
  --type edge --listen 33434 --node-id edge

./build/examples/moq_fabric_relay \
  --cert build/server-cert.pem --key build/server-key.pem \
  --type via --listen 33435 --peer 127.0.0.1:33434 --node-id via

./build/examples/moq_fabric_producer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --peer 127.0.0.1:33434 --listen 33450

./build/examples/moq_fabric_subscriber \
  --cert build/server-cert.pem --key build/server-key.pem \
  --peer 127.0.0.1:33435 --listen 33451
```

```mermaid
flowchart LR
  producer["producer stub"] -- dials --> edge["edge :33434"]
  via["via :33435"] -- dials --> edge
  subscriber["subscriber stub"] -- dials --> via
```

Give every process a distinct `--listen` port and a distinct `--node-id`. The numeric node id is the hash of that string. Two nodes with the same label look like the same relay.

The via log shows the announce and the subscribe. It does not print `received`, because a relay does not subscribe. Objects are forwarded by the library.

## Two peers talking over node channels

`moq_fabric_peer` is one program you run twice. It uses node channels rather than tracks. A node channel is a unidirectional stream from one node to another node anywhere in the fabric. It has no track, announce, or subscribe. [api.md](api.md) describes the calls.

One run is given the other's node. That run opens a channel to it and writes a line each second. The other run sees the new channel and opens one back. Each channel carries data one way, so the pair carries data both ways.

```sh
./build/examples/moq_fabric_peer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --node-id alice --listen 33460

./build/examples/moq_fabric_peer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --node-id bob --listen 33461 --peer 127.0.0.1:33460 --remote alice
```

```mermaid
flowchart LR
  bob["peer bob :33461"] -- dials --> alice["peer alice :33460"]
  bob -- "channel 1, bob to alice" --> alice
  alice -- "channel 2, alice to bob" --> bob
```

`--remote alice` names a directly connected peer by its `--node-id` label. Bob waits until that peer is up, then opens the channel. The logs show each run opening its channel and the lines going both ways:

```text
[bob] [info] peer bob node id 48570.56359:40352.2840 listening on 33461
[bob] [info] peer up session 1
[bob] [info] opened channel 1 to alice
[bob] [info] sent "hello from bob 1" on channel 1 to alice
[bob] [info] channel 2 opened by alice
[bob] [info] received "hello from alice 1" on channel 2 from alice

[alice] [info] peer alice node id 42774.27441:28874.1032 listening on 33460
[alice] [info] peer up session 1
[alice] [info] channel 1 opened by bob
[alice] [info] received "hello from bob 1" on channel 1 from bob
[alice] [info] opened channel 2 to bob
[alice] [info] sent "hello from alice 1" on channel 2 to bob
```

Channel ids are local to each node. Bob's channel 1 is alice's channel 1 only by chance.

Stop bob with Ctrl-C and the two close events show:

```text
[bob] [info] finished channel 1 to alice
[alice] [info] channel 1 from bob finished
[alice] [info] peer down session 1
[alice] [info] channel 2 to bob was reset
```

Bob finishes the channel he opened, so alice sees a clean finish. Alice's channel to bob is reset when the session goes away. Start bob again and both channels are opened again, with new ids.

### Through a relay

A channel reaches any node in the fabric, not only a direct peer. `--remote` only searches the direct peers, so through a relay, give the target's numeric node id with `--remote-id`. Each run prints its id on its first line.

```sh
./build/examples/moq_fabric_relay \
  --cert build/server-cert.pem --key build/server-key.pem \
  --listen 33434 --node-id edge

./build/examples/moq_fabric_peer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --node-id alice --listen 33460 --peer 127.0.0.1:33434
# [alice] [info] peer alice node id 42774.27441:28874.1032 listening on 33460

./build/examples/moq_fabric_peer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --node-id bob --listen 33461 --peer 127.0.0.1:33434 --remote-id 42774.27441:28874.1032
```

```mermaid
flowchart LR
  alice["peer alice :33460"] -- dials --> edge["relay edge :33434"]
  bob["peer bob :33461"] -- dials --> edge
  bob -. "channel to alice" .-> alice
  alice -. "channel to bob" .-> bob
```

The relay forwards both channels. Its delegate gets no channel callbacks, because neither channel is addressed to it. Alice is not told bob's id. She opens her channel back to the node that opened one to her. The two ends are not direct peers, so their logs name each other by numeric id.

The id is a hash of the `--node-id` label, so it stays the same across restarts. Copy it from the other run's log rather than computing it.

## A stub relay

`--type stub` on `moq_fabric_relay` advertises `NodeType::kStub` and dials the peers you pass. In the protocol, a stub is a child of an edge: it dials that edge, and other relays dial the edge. The producer and subscriber binaries are stubs in that sense. They dial the relay, and the relay is not given their listen port.

`PeerManager` binds `listen_port` for every node type, including a stub. These examples still listen. Leave the producer and subscriber ports undialed.

## moq_fabric_relay

Forwards announcements, subscribes, and objects. It never calls `Announce`, `Subscribe`, or `SendData`.

```text
moq_fabric_relay --cert FILE --key FILE [--node-id ID] [--type edge|via|stub]
                  [--listen PORT] [--peer HOST:PORT]...
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--cert` | required | PEM certificate this process presents. |
| `--key` | required | Matching unencrypted PEM private key. |
| `--node-id` | `relay` | Contact label. Hashed as the node id. |
| `--type` | `edge` | `edge`, `via`, or `stub`. Sets `Config::node_type`. |
| `--listen` | `33434` | UDP port. Must be from 1 to 65535. |
| `--peer` | none | `host:port` to dial. Repeat for more than one peer. |

`--type` is only accepted by this binary.

| Type | What to run |
| --- | --- |
| `edge` | The usual listener. Producers, subscribers, vias, and stubs dial it. It can also dial with `--peer`. |
| `via` | Forwards between relays. Give it its own `--listen` port and `--peer` the edge or the next relay. |
| `stub` | Dial an edge with `--peer`. Other relays should dial that edge. |

An empty `--peer` list means this process only accepts connections. Repeat `--peer` to dial several relays.

### How the relay uses the API

`main` maps the flags onto `Config` and starts one `PeerManager`. Construction binds the UDP port and dials every peer. The delegate is registered after construction, then cleared before the manager is destroyed.

```cpp
moq::fabric::PeerManager peers(config);
peers.SetDelegate(&app);
// run until SIGINT or SIGTERM
peers.SetDelegate(nullptr);
```

`RelayApp` implements `Delegate` only to log. The library forwards without those callbacks.

| Callback | What the relay prints |
| --- | --- |
| `OnPeerUp` | `peer up session <id>` after a handshake. |
| `OnPeerDown` | `peer down session <id>` when that session drops. |
| `OnPeerTrack` | `track announced` or `track withdrawn`, plus the scope, namespace, and name. |
| `OnPeerNamespace` | The same for a namespace-only announcement. |
| `OnPeerSubscribe` | `subscribe <track> hash <full-name hash>`. |
| `OnPeerUnsubscribe` | The scope and hash, and whether some other peer still subscribes. |

`OnPeerData` is left at the empty default. A relay that does not call `Subscribe` has no local subscription, so object bytes are forwarded to other peers and are not delivered to this delegate.

`Config::node_type` is copied into the node information advertised on each session. The library forwards announces, subscribes, and objects for `kEdge`, `kVia`, and `kStub` alike. The type tells peers the role. [relay-protocol.md](relay-protocol.md) describes that behavior.

`check_interval_ms` is set to `2000`, the shortest interval the library accepts. Disconnected peers are dialed again on that interval. Shutdown waits about half of it for the check thread.

## moq_fabric_producer

Dials one or more relays as `NodeType::kStub`, announces one track, and publishes a datagram when `OnPeerSubscribe` runs for that track. A background thread sends another datagram on each interval while any subscriber remains.

```text
moq_fabric_producer --cert FILE --key FILE --peer HOST:PORT
                     [--node-id ID] [--listen PORT]
                     [--namespace TEXT] [--track TEXT] [--scope N]
                     [--interval-ms N] [--payload TEXT]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--cert`, `--key` | required | Same certificate rules as the relay. |
| `--peer` | required | Relay `host:port`. Repeat to dial more than one. |
| `--node-id` | `producer` | Contact label. |
| `--listen` | `33450` | UDP port this process binds. Do not dial it from the relay. |
| `--namespace` | `demo` | One namespace tuple. |
| `--track` | `object` | Track name. Together with the namespace this is `demo/object`. |
| `--scope` | `0` | Scope ID of the track. It reaches only subscribers in the same scope. |
| `--interval-ms` | `1000` | Delay between later objects. From 1 to 600000. |
| `--payload` | `hello` | Object text. A space and a sequence number are appended, so the first object is `hello 1`. |

`--type` is rejected. The node type is always `kStub`.

The subscriber must use the same `--namespace`, `--track`, and `--scope`. With another `--scope`, a second producer of the same name publishes a different track. A second producer of a different track can share the relay:

```sh
./build/examples/moq_fabric_producer \
  --cert build/server-cert.pem --key build/server-key.pem \
  --peer 127.0.0.1:33434 --listen 33452 --node-id camera \
  --namespace room --track video --payload frame --interval-ms 40
```

### How the producer uses the API

The track is one namespace tuple plus a name, in the scope from `--scope`. `HashTrack` is the full-name hash used later by `SendData` and by the subscribe callbacks. The scope travels beside it.

```cpp
const auto track = MakeTrack(name_space, track_name, scope_id); // name_space = {"demo"}, name = "object"
const auto track_hash = moq::fabric::PeerManager::HashTrack(track);
```

Order in `main`:

1. Check the certificate files.
2. Construct `ProducerApp`. It remembers the track hash and starts no QUIC yet.
3. Construct `PeerManager`. This binds `--listen` and dials `--peer`.
4. `Attach` stores the manager pointer the callback will use.
5. Start the publish thread. It waits until a subscribe arrives.
6. `SetDelegate`.
7. `Announce(track, Announcement::kTrack, Encoding::kMoqt18)`.

`Announce` records the track and sends it on sessions that are already up. A session that connects later receives the stored announce during handshake sync. That is why the producer can announce immediately after `SetDelegate`, including when the dial has not finished.

`OnPeerSubscribe` runs on a peering thread. The producer ignores any scope or hash other than its own track. For its track it:

1. Stores `SubscribeParams::priority` when the subscriber sent a non-zero priority. Zero keeps the previous priority, which starts at 10.
2. Marks the track as wanted.
3. Schedules the next interval object one `--interval-ms` later. A second subscribe, while one is already active, does not push that deadline out.
4. Calls `SendData` once, outside the mutex.

```cpp
peers->SendData(track.scope_id,
                track_hash,
                priority,
                /*ttl_ms=*/1000,
                moq::fabric::DataType::kDatagram,
                /*group_id=*/sequence,
                /*subgroup_id=*/0,
                payload);
```

`payload` is `std::shared_ptr<const std::vector<uint8_t>>` holding `hello 1`, `hello 2`, and so on. The library adds the fabric header. `group_id` is that sequence number. Datagram delivery does not use the group or subgroup to select a stream. `SendData` with no current subscriber does nothing.

`OnPeerUnsubscribe` clears the publishing flag only when `subscribers_remain` is false. One subscriber leaving while another remains keeps the interval loop running.

The interval loop waits until the deadline, then calls the same `SendData` path. It stops waiting when the last subscriber is gone or the process is stopping.

Callbacks and the interval thread share the manager pointer, the priority, and the sequence number under a mutex. `SendData` is called after that mutex is released. `PeerManager` methods are safe from the application thread and from a delegate callback. Holding the application's lock across `SendData` can deadlock if the library calls back into the delegate on the same thread.

Shutdown order matters because the interval thread calls `SendData`:

1. `SetDelegate(nullptr)` so new callbacks are not installed.
2. A guard declared after the `PeerManager` joins the interval thread while the manager is still alive.
3. The `PeerManager` destructor then closes sessions and joins the QUIC threads.
4. `ProducerApp`'s destructor joins the thread again if an exception destroyed the objects in a different order.

Do not destroy the manager or the delegate from inside `OnPeerSubscribe`.

## moq_fabric_subscriber

Dials one or more relays as `NodeType::kStub`, subscribes to one track, and prints each object payload.

```text
moq_fabric_subscriber --cert FILE --key FILE --peer HOST:PORT
                       [--node-id ID] [--listen PORT]
                       [--namespace TEXT] [--track TEXT] [--scope N]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--cert`, `--key` | required | Same certificate rules as the relay. |
| `--peer` | required | Relay `host:port`. Repeat to dial more than one. |
| `--node-id` | `subscriber` | Contact label. |
| `--listen` | `33451` | UDP port this process binds. Do not dial it from the relay. |
| `--namespace` | `demo` | Must match the producer. |
| `--track` | `object` | Must match the producer. |
| `--scope` | `0` | Must match the producer. |

### How the subscriber uses the API

`Subscribe` is called once, from `main`, after `SetDelegate`. The parameters are fixed:

| Field | Value | Effect |
| --- | --- | --- |
| `priority` | `10` | Forwarded to the producer, which uses it on `SendData`. |
| `delivery_timeout_ms` | `1000` | Carried on the subscribe. |
| `forward` | `1` | Asks peers to forward objects. |
| `expires_ms` | unset | The subscribe stays until the process exits. |
| `new_group_request_id` | unset | The subscriber is not asking for a new group. |

```cpp
moq::fabric::SubscribeParams params;
params.priority = 10;
params.delivery_timeout_ms = 1000;
params.forward = 1;
peers.Subscribe(track, params);
```

`Subscribe` records local interest and sends it to peers that are already connected. A later handshake sync sends the same subscribe. The local delegate is not called for this node's own subscribe. The producer receives `OnPeerSubscribe`.

`OnPeerData` runs only for a scope and full-name hash this node has subscribed to. The subscriber compares them with its `--scope` and `HashTrack` of `demo/object` and logs the payload bytes as text. For these datagrams, `is_new_stream` is false and `stream_id` is empty. Those arguments are unused here.

`OnPeerTrack` logs when the matching track is announced or withdrawn. The subscribe is already in place, so the callback does not call `Subscribe` again. `UpdateSubscribe` would be the call that changes parameters of an existing subscribe.

## moq_fabric_peer

Opens node channels and writes a line on each one every interval. Run it twice, with one run given the other's node, to send data both ways.

```text
moq_fabric_peer --cert FILE --key FILE [--node-id ID] [--listen PORT]
                 [--peer HOST:PORT]... [--remote ID] [--remote-id N]
                 [--interval-ms N] [--payload TEXT] [--ttl-ms N]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--cert`, `--key` | required | Same certificate rules as the relay. |
| `--node-id` | `peer` | Contact label. Give each run a different one. |
| `--listen` | `33460` | UDP port. Give each run on one host a different one. |
| `--peer` | none | `host:port` to dial. Leave it out on the run that only listens. Repeat to dial more than one. |
| `--remote` | none | `--node-id` label of a directly connected peer to open a channel to. |
| `--remote-id` | none | Numeric node id to open a channel to, as `a.b:c.d` from the other run's first log line, or as a plain number. Reaches a node through relays. |
| `--interval-ms` | `1000` | Delay between lines. From 1 to 600000. |
| `--payload` | `hello from <node id>` | Line text. A space and a sequence number are appended. It must not contain a newline. |
| `--ttl-ms` | `0` | TTL passed to `CreateNodeChannel`. A line not sent within that many milliseconds resets the channel. `0` is no limit. |

Without `--remote` or `--remote-id`, a run opens no channel of its own. It only answers channels opened to it. `--namespace`, `--track`, `--scope`, and `--type` are rejected. The node type is always `kEdge`, because a run can be dialed by the other run or by a relay.

### How the peer uses the API

`main` checks the certificate, constructs `PeerApp` and `PeerManager`, calls `SetDelegate`, and starts the send thread. There is no `Announce` or `Subscribe`. A channel needs only a route to the target node.

Each interval the send thread first opens any channel it is missing. The targets are:

- the direct peer whose contact equals `--remote`, found in `Peers()`
- the `--remote-id` node
- every node that has opened a channel to this run

```cpp
const auto opened = peers->CreateNodeChannel(node_id, moq::fabric::DataType::kAppData, /*priority=*/5, ttl_ms);
```

`kErrorNoRoute` means the node is not reachable yet, and the thread tries again next interval. On `kOk` it keeps `opened.channel_id`, and the first write is the line `moq-fabric-peer/1`. `kAppData` tells the receiver only that the application defines the bytes. That first line names the application protocol, and the receiver closes a channel that starts with anything else.

The thread then writes one line to every open channel with `SendToNodeChannel`. Each write is queued in order on the channel's stream. A channel can close before the thread records it, for example with a short `--ttl-ms`, and then no `OnPeerChannelClosed` reaches the peer for it. A write that returns `kErrorNotFound` makes the thread forget that channel, so the next interval opens a new one.

The send thread also reads `Peers()` each interval to remember the contact label of each direct peer for log lines. The receive callbacks only read those labels, so they make no `PeerManager` query.

`OnPeerChannelData` runs on the target. `is_new_channel` is true on the first call for a channel, and `source_node_id` is the node that opened it. The peer remembers that node so the send thread opens a channel back. The bytes are a stream. One write can arrive in pieces, or two writes together, so the callback buffers per `channel_id` and logs whole lines.

`OnPeerChannelClosed` runs for both kinds of channel:

| Channel | Why it closed | `reset` | What the peer does |
| --- | --- | --- | --- |
| One it opened | The receiver stopped it, the TTL ran out, or the path was lost | always true | Forgets the channel. The send thread opens a new one when the node is reachable again. An id it has not recorded yet is ignored here and caught by the next write. |
| One opened to it | The sender called `CloseNodeChannel` | false | Forgets the channel and stops answering that node. |
| One opened to it | The sender reset it, or the path was lost | true | The same. |

Shutdown calls `CloseNodeChannel(channel_id)` on every channel this run opened. That queues a finish behind the lines already written, so the other run sees `finished` rather than a reset. `main` waits 200 ms for the finish to go out, then clears the delegate and destroys the manager. A guard declared after the manager does the same work if an exception unwinds `main`.

The channel maps and the send state share one mutex. `PeerManager` calls are made after it is released.

## What crosses the relay

With the producer and subscriber both dialing one edge, the library moves five kinds of information. The example logs are the application view of that path.

1. Each dial completes a QUIC handshake. `OnPeerUp` runs on the nodes that see the session. The relay's accepted session and the stub's outbound session are different session ids.
2. The producer's announce is synced to the edge. The edge calls `OnPeerTrack` and forwards the announce to its other peers. The subscriber calls `OnPeerTrack` and prints `track announced 0:demo/object`.
3. The subscriber's `Subscribe` reaches the edge. The edge calls `OnPeerSubscribe`, forwards the subscribe, and the producer calls `OnPeerSubscribe`.
4. The producer `SendData` datagram follows the subscribe back. The edge forwards it. The subscriber's `OnPeerData` prints `received hello N`.
5. Further datagrams use the same path until the last subscriber is gone or a process stops.

A via in the middle is another forwarder on that path. It logs the announce and the subscribe. The producer and subscriber still talk only to the relay they dialed.

## Calls these examples leave alone

The binaries cover announce, subscribe, datagram `SendData`, node channels, and the delegate callbacks above. An application that implements MoQ also uses the rest of [api.md](api.md):

| Call | When an application uses it |
| --- | --- |
| `Withdraw` | The publisher stops advertising the track or namespace. |
| `UpdateSubscribe` | Priority, timeout, or forward changes for an existing subscribe. |
| `Unsubscribe` | This node no longer wants the track. |
| `HasSubscribers` | The publisher checks for peer interest without waiting for the next callback. The producer uses `OnPeerSubscribe` and `OnPeerUnsubscribe` instead. |
| `SendData` with `kNewStream` and `kExistingStream` | Objects that must arrive on one QUIC stream per `(group_id, subgroup_id)`. |
| `EndSubgroup` | Finish or reset that stream. |
| `Announcement::kNamespace` | Advertise a namespace that covers many tracks. The relay logs it through `OnPeerNamespace`. |

`kControlSignaling`, `kFetchNewStream`, `kFetchExistingStream`, and `kAppData` are channel data types. `SendData` does not accept them. `moq_fabric_peer` opens its channels with `kAppData`.

## Failures you can hit while trying the binaries

| Message | Cause |
| --- | --- |
| `pass --cert and --key` | A required path was omitted. |
| `certificate file not found` or `private key file not found` | The path does not name a regular file. |
| `certificate is expired` or `certificate is not yet valid` | The validity dates failed the check. Renew the file. |
| `certificate is signed with MD5 or SHA-1` | The signature is not SHA-2. |
| `private key does not match the certificate` | `--key` is a different key, or the PEM is encrypted. |
| `pass --peer host:port` | The producer or subscriber has nobody to dial. |
| `--remote-id must be a.b:c.d ...` | `moq_fabric_peer` was given an id that is neither four 16-bit parts nor a plain number. |
| No `opened channel` line on the run given `--remote` | No connected direct peer has that `--node-id` label. Through a relay, use `--remote-id`. |
| `The picoquic network thread could not start on UDP port ...` | `--listen` is already taken. Pick another port. |
| `Failed to resolve peer` | `--peer` host does not resolve. |
| `Failed to create picoquic context; check the certificate and key files` | The library could not load the pair. The example check normally reports the specific problem first. |

`Announce`, `Subscribe`, and `SendData` do not throw when the peer is not up yet or when nobody is subscribed. They update local state, or they do nothing, until a session and a subscribe exist.
