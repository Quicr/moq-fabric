// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <spdlog/spdlog.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace moq::fabric {

    /**
     * @brief Role of this node in the relay network
     */
    enum class NodeType : uint8_t
    {
        kVia = 0, ///< Relay that only forwards between relays
        kEdge,    ///< Relay that also has clients
        kStub,    ///< Relay that is a stub edge
    };

    /// Cost of a node when no other metric is configured. Lower path sums are preferred.
    inline constexpr std::uint64_t kDefaultNodeMetric = 100;

    /**
     * @brief How an announcement should be interpreted
     */
    enum class Announcement : uint8_t
    {
        kTrack = 0, ///< A single track name
        kNamespace, ///< A namespace, which may cover many tracks
    };

    /**
     * @brief MoQT draft used to encode objects for one publish
     *
     * @details A publisher has one encoding. `Announce` records it for the namespace or track, and
     *      every object for that publish uses it. The wire value is the draft number.
     */
    enum class Encoding : uint8_t
    {
        kMoqt16 = 16,
        kMoqt18 = 18,
        kMoqt22 = 22,
        kMoqt23 = 23,
    };

    /// True when `value` is one of the encoding drafts.
    inline bool IsEncoding(std::uint8_t value)
    {
        return value == static_cast<std::uint8_t>(Encoding::kMoqt16) ||
               value == static_cast<std::uint8_t>(Encoding::kMoqt18) ||
               value == static_cast<std::uint8_t>(Encoding::kMoqt22) ||
               value == static_cast<std::uint8_t>(Encoding::kMoqt23);
    }

    /**
     * @brief How an object is carried between relays
     */
    enum class DataType : uint8_t
    {
        kDatagram = 0,
        kExistingStream,
        kNewStream,
        kControlSignaling,
        kFetchNewStream,
        kFetchExistingStream,
        kAppData, ///< Application data on a node channel. The data type is further signaled in the app data stream.
    };

    /// True for the types a node channel can carry. Track object types are not channel types.
    inline constexpr bool IsChannelType(DataType type)
    {
        return type == DataType::kControlSignaling || type == DataType::kFetchNewStream ||
               type == DataType::kFetchExistingStream || type == DataType::kAppData;
    }

    /// Result of a node channel call.
    enum class NodeChannelStatus : uint8_t
    {
        kOk = 0,
        kErrorNoRoute,         ///< No peer path reaches the node, or the node is this node
        kErrorInvalidDataType, ///< The data type is not a channel type
        kErrorNotFound,        ///< No open channel has that id
        kErrorTtlUnsupported,  ///< `ttl_ms` is not zero, and this build cannot read how much of a stream was sent
    };

    struct NodeChannelResult
    {
        NodeChannelStatus status{ NodeChannelStatus::kOk };
        /// Local id of the new channel. Zero when `status` is not kOk.
        std::uint64_t channel_id{ 0 };
    };

    /**
     * @brief One MOQT scope, a domain in which track names are unique
     *
     * @details Construction from an integer is explicit, so a scope cannot be mistaken for a hash or
     *      any other integer argument.
     */
    struct ScopeId
    {
        std::uint64_t value{ 0 };

        constexpr ScopeId() = default;
        constexpr explicit ScopeId(std::uint64_t id)
          : value(id)
        {
        }

        friend constexpr bool operator==(ScopeId lhs, ScopeId rhs) { return lhs.value == rhs.value; }
        friend constexpr bool operator!=(ScopeId lhs, ScopeId rhs) { return lhs.value != rhs.value; }
        friend constexpr bool operator<(ScopeId lhs, ScopeId rhs) { return lhs.value < rhs.value; }
    };

    /**
     * @brief Track identity carried by the fabric protocol
     *
     * @details The namespace is an ordered list of tuple values, the same shape MoQ uses, without
     *      depending on a MoQ session. `name` is empty when the announcement is namespace-only.
     *      Two scopes can use the same namespace and name for two different tracks.
     */
    struct TrackName
    {
        std::vector<std::vector<uint8_t>> name_space;
        std::vector<uint8_t> name;
        ScopeId scope_id;
    };

    /**
     * @brief Subscribe parameters exchanged with peers
     */
    struct SubscribeParams
    {
        uint8_t priority{ 0 };
        uint64_t delivery_timeout_ms{ 0 };
        uint64_t expires_ms{ 0 };
        uint8_t forward{ 1 };
        std::optional<uint64_t> new_group_request_id;
    };

    /**
     * @brief Configuration for one peering node
     *
     * @details Transport certificates are file paths, never embedded. Leave `logger` empty to have
     *      the library create one.
     */
    struct Config
    {
        std::string node_id;
        NodeType node_type{ NodeType::kEdge };

        /// Cost advertised for this node. A peering session uses its own metric when that value is greater.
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

    /**
     * @brief Application callbacks
     *
     * @details The library runs these on its own threads. The application translates them into whatever
     *      protocol it implements, such as MoQ. Every method has an empty default.
     *
     *      SetDelegate(nullptr) before destroying the delegate. Callbacks already running may still
     *      finish.
     */
    class Delegate
    {
      public:
        virtual ~Delegate() = default;

        /// A peer subscribed to this name. Subscribe locally if the application publishes it.
        virtual void OnPeerSubscribe(const TrackName& name, std::uint64_t track_hash, const SubscribeParams& params)
        {
            (void)name;
            (void)track_hash;
            (void)params;
        }

        /**
         * @brief A peered subscribe was withdrawn
         *
         * @param scope_id            Scope of the track
         * @param track_hash           Full track name hash
         * @param subscribers_remain   True when some other peer still subscribes to the track
         */
        virtual void OnPeerUnsubscribe(ScopeId scope_id, std::uint64_t track_hash, bool subscribers_remain)
        {
            (void)scope_id;
            (void)track_hash;
            (void)subscribers_remain;
        }

        /// A peer announced or withdrew a namespace. `encoding` is the publisher's object draft.
        virtual void OnPeerNamespace(ScopeId scope_id,
                                     const std::vector<std::vector<uint8_t>>& name_space,
                                     Encoding encoding,
                                     bool withdrawn)
        {
            (void)scope_id;
            (void)name_space;
            (void)encoding;
            (void)withdrawn;
        }

        /// A peer announced or withdrew a track. `encoding` is the publisher's object draft.
        virtual void OnPeerTrack(const TrackName& name, Encoding encoding, bool withdrawn)
        {
            (void)name;
            (void)encoding;
            (void)withdrawn;
        }

        /// Object bytes from a peer for a name this node subscribed to.
        /// `stream_id` is assigned by this node and is unique across all peering sessions. It is not
        /// the peer's QUIC stream id.
        virtual void OnPeerData(ScopeId scope_id,
                                std::uint64_t track_hash,
                                bool is_new_stream,
                                std::optional<std::uint64_t> stream_id,
                                std::shared_ptr<const std::vector<uint8_t>> data)
        {
            (void)scope_id;
            (void)track_hash;
            (void)is_new_stream;
            (void)stream_id;
            (void)data;
        }

        /// The stream that was carrying objects for a track closed. `stream_id` is the value given to
        /// `OnPeerData`. A purged session reports `reset` because the QUIC stream will not close on its own.
        virtual void OnPeerStreamClosed(ScopeId scope_id, std::uint64_t track_hash, std::uint64_t stream_id, bool reset)
        {
            (void)scope_id;
            (void)track_hash;
            (void)stream_id;
            (void)reset;
        }

        /**
         * @brief Bytes on a node channel that another node opened toward this node
         *
         * @param source_node_id  Node that created the channel
         * @param channel_id      Assigned by this node. Unique across channels and streams on this node.
         * @param type            Data type the sender gave to CreateNodeChannel
         * @param is_new_channel  True on the first callback for the channel. `data` can be empty then.
         * @param data            Channel bytes, without the fabric header
         */
        virtual void OnPeerChannelData(std::uint64_t source_node_id,
                                       std::uint64_t channel_id,
                                       DataType type,
                                       bool is_new_channel,
                                       std::shared_ptr<const std::vector<uint8_t>> data)
        {
            (void)source_node_id;
            (void)channel_id;
            (void)type;
            (void)is_new_channel;
            (void)data;
        }

        /**
         * @brief A node channel closed without this node calling CloseNodeChannel for it
         *
         * @details On the receiving node, the inbound channel finished or was reset. On the sending
         *      node, the channel was stopped by the remote side, lost its peering session, or was
         *      reset because data was not transmitted within the TTL.
         *
         * @param node_id     The other end: the source of an inbound channel, the target of an outbound one
         * @param channel_id  Id from CreateNodeChannel or OnPeerChannelData
         * @param reset       False only when the sender finished an inbound channel cleanly
         */
        virtual void OnPeerChannelClosed(std::uint64_t node_id, std::uint64_t channel_id, bool reset)
        {
            (void)node_id;
            (void)channel_id;
            (void)reset;
        }

        /// An outbound or accepted peering session finished its handshake.
        virtual void OnPeerUp(std::uint64_t session_id) { (void)session_id; }

        /// A peering session disconnected. Called once per connection, after its OnPeerUp and with the same
        /// session_id. A connection that fails before its handshake can report OnPeerDown without OnPeerUp.
        virtual void OnPeerDown(std::uint64_t session_id) { (void)session_id; }
    };

    /// Whether this node accepted the peer or opened the connection itself.
    enum class PeerOrigin : std::uint8_t
    {
        kAccepted = 0, ///< The peer connected to this node and the connection was accepted
        kDialed,       ///< This node opened the connection to the peer
    };

    /// Handshake state of one peering session.
    enum class PeerLinkStatus : std::uint8_t
    {
        kConnecting = 0,
        kConnected,
        kDisconnected,
    };

    /// Fabric node id text. This is `NodeId::Value(uint64_t)`, `high.high:low.low`.
    std::string FormatNodeId(std::uint64_t id);

    /// One peering session, copied for readers outside the peering threads.
    struct PeerSnapshot
    {
        std::uint64_t session_id{ 0 };
        PeerOrigin origin{ PeerOrigin::kAccepted };
        PeerLinkStatus status{ PeerLinkStatus::kConnecting };
        std::string host;
        std::uint16_t port{ 0 };

        /// True after the peering handshake has supplied the remote node identity.
        bool identified{ false };
        std::uint64_t node_id{ 0 };
        std::string contact;
        NodeType node_type{ NodeType::kEdge };

        /// Smoothed RTT in microseconds. Zero when the connection has no sample yet.
        std::uint64_t srtt_us{ 0 };

        /// Metric configured for this peering session. Zero when add-peer did not set one.
        std::uint64_t metric{ 0 };

        /// Metric written into this node's advertisements on this session.
        std::uint64_t node_metric{ 0 };

        /// Unix time in microseconds when the current attempt became connected. Zero otherwise.
        std::uint64_t connect_time_us{ 0 };

        /// Tracks this relay is forwarding to the peer because of a subscribe.
        std::uint64_t subscribe_tracks{ 0 };

        /// Tracks arriving from the peer that this relay is forwarding onward.
        std::uint64_t publishes{ 0 };

        /// QUIC streams currently open on this session. The control stream, object streams received
        /// from the peer, and object streams this relay has opened toward the peer.
        std::uint64_t active_streams{ 0 };
    };

    /// Result of an admin add, remove, restart, or metric change for one peer address.
    struct PeerAdminResult
    {
        bool ok{ false };
        std::string host;
        std::uint16_t port{ 0 };
        /// Set when the call carried a session metric.
        std::optional<std::uint64_t> metric;
        std::string action;
        std::string message;
    };

} // namespace moq::fabric
