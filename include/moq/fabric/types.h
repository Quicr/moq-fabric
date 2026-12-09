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

    /// Position of one object in a track.
    struct Location
    {
        std::uint64_t group{ 0 };
        std::uint64_t object{ 0 };
    };

    /// Order of groups in a response. The values are the MoQT ones.
    enum class GroupOrder : uint8_t
    {
        kAscending = 1,
        kDescending = 2,
    };

    /// A request that a peer sent to this node, named by the requesting node and its request id.
    struct PeerRequest
    {
        std::uint64_t node_id{ 0 };
        std::uint64_t request_id{ 0 };

        friend constexpr bool operator==(const PeerRequest& lhs, const PeerRequest& rhs)
        {
            return lhs.node_id == rhs.node_id && lhs.request_id == rhs.request_id;
        }
        friend constexpr bool operator!=(const PeerRequest& lhs, const PeerRequest& rhs) { return !(lhs == rhs); }
        friend constexpr bool operator<(const PeerRequest& lhs, const PeerRequest& rhs)
        {
            return lhs.node_id < rhs.node_id || (lhs.node_id == rhs.node_id && lhs.request_id < rhs.request_id);
        }
    };

    /// A range of objects to fetch. The library copies both ends without interpreting them.
    struct FetchParams
    {
        uint8_t priority{ 0 };
        GroupOrder group_order{ GroupOrder::kAscending };
        Location start;
        Location end;
    };

    /// The publisher's answer to a fetch.
    struct FetchOk
    {
        GroupOrder group_order{ GroupOrder::kAscending };
        bool end_of_track{ false };
        Location end;
    };

    /// Answer to a track status request.
    struct TrackStatusOk
    {
        GroupOrder group_order{ GroupOrder::kAscending };
        /// Unset when the track does not have objects yet.
        std::optional<Location> largest;
    };

    /// A failed request. `code` is a MoQT REQUEST_ERROR code.
    struct RequestError
    {
        std::uint32_t code{ 0 };
        std::string reason;
    };

    /// REQUEST_ERROR codes that the library sends itself.
    inline constexpr std::uint32_t kRequestInternalError = 0x0;
    inline constexpr std::uint32_t kRequestTimeout = 0x2;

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

        /// How long a request that this node sends waits for its answer.
        uint32_t request_timeout_ms{ 5000 };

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
     *      Four callbacks name a track by hash and come in two forms. The library calls the form with
     *      `scope_id`, whose default passes scope 0 on to the form without it.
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
            if (scope_id == ScopeId{}) {
                OnPeerUnsubscribe(track_hash, subscribers_remain);
            }
        }

        /// Scope 0 only.
        virtual void OnPeerUnsubscribe(std::uint64_t track_hash, bool subscribers_remain)
        {
            (void)track_hash;
            (void)subscribers_remain;
        }

        /// A peer announced or withdrew a namespace. `encoding` is the publisher's object draft.
        virtual void OnPeerNamespace(ScopeId scope_id,
                                     const std::vector<std::vector<uint8_t>>& name_space,
                                     Encoding encoding,
                                     bool withdrawn)
        {
            if (scope_id == ScopeId{}) {
                OnPeerNamespace(name_space, encoding, withdrawn);
            }
        }

        /// Scope 0 only.
        virtual void OnPeerNamespace(const std::vector<std::vector<uint8_t>>& name_space,
                                     Encoding encoding,
                                     bool withdrawn)
        {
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
        /// `session_id` is the ingress peering session. A QUIC stream id is unique only on that session.
        virtual void OnPeerData(std::uint64_t session_id,
                                ScopeId scope_id,
                                std::uint64_t track_hash,
                                bool is_new_stream,
                                std::optional<std::uint64_t> stream_id,
                                std::shared_ptr<const std::vector<uint8_t>> data)
        {
            if (scope_id == ScopeId{}) {
                OnPeerData(session_id, track_hash, is_new_stream, stream_id, std::move(data));
            }
        }

        /// Scope 0 only.
        virtual void OnPeerData(std::uint64_t session_id,
                                std::uint64_t track_hash,
                                bool is_new_stream,
                                std::optional<std::uint64_t> stream_id,
                                std::shared_ptr<const std::vector<uint8_t>> data)
        {
            (void)session_id;
            (void)track_hash;
            (void)is_new_stream;
            (void)stream_id;
            (void)data;
        }

        /// The peer closed the stream that was carrying objects for a track.
        /// `session_id` is the ingress peering session. A purged session reports `reset` because the
        /// QUIC stream will not close on its own.
        virtual void OnPeerStreamClosed(std::uint64_t session_id,
                                        ScopeId scope_id,
                                        std::uint64_t track_hash,
                                        std::uint64_t stream_id,
                                        bool reset)
        {
            if (scope_id == ScopeId{}) {
                OnPeerStreamClosed(session_id, track_hash, stream_id, reset);
            }
        }

        /// Scope 0 only.
        virtual void OnPeerStreamClosed(std::uint64_t session_id,
                                        std::uint64_t track_hash,
                                        std::uint64_t stream_id,
                                        bool reset)
        {
            (void)session_id;
            (void)track_hash;
            (void)stream_id;
            (void)reset;
        }

        /**
         * @brief A peer asked for objects of a track that this node announced, itself or through a namespace
         *
         * @details Answer with PeerManager::AcceptFetch and send the objects with SendFetchData and
         *      EndFetch, in any order, or fail it with PeerManager::RejectRequest.
         */
        virtual void OnPeerFetch(const PeerRequest& request, const TrackName& name, const FetchParams& params)
        {
            (void)request;
            (void)name;
            (void)params;
        }

        /// The peer cancelled that fetch or is unreachable, or its stream did not open. Stop sending its objects.
        virtual void OnPeerFetchCancel(const PeerRequest& request) { (void)request; }

        /**
         * @brief The publisher's answer to PeerManager::Fetch
         *
         * @details It can arrive before, between, or after the data callbacks. `encoding` is the MoQT
         *      draft that the publisher announced.
         */
        virtual void OnPeerFetchOk(std::uint64_t request_id, const FetchOk& ok, Encoding encoding)
        {
            (void)request_id;
            (void)ok;
            (void)encoding;
        }

        /// Bytes of the fetch stream, in order. Chunks do not follow object boundaries.
        virtual void OnPeerFetchData(std::uint64_t request_id, std::shared_ptr<const std::vector<uint8_t>> data)
        {
            (void)request_id;
            (void)data;
        }

        /// The fetch stream ended. `reset` is true when it was reset or its session was lost.
        virtual void OnPeerFetchEnd(std::uint64_t request_id, bool reset)
        {
            (void)request_id;
            (void)reset;
        }

        /// A peer asked for the state of a track that this node announced, itself or through a namespace.
        /// Answer with PeerManager::AnswerTrackStatus or PeerManager::RejectRequest.
        virtual void OnPeerTrackStatus(const PeerRequest& request, const TrackName& name)
        {
            (void)request;
            (void)name;
        }

        /// The answer to PeerManager::RequestTrackStatus.
        virtual void OnPeerTrackStatusOk(std::uint64_t request_id, const TrackStatusOk& ok)
        {
            (void)request_id;
            (void)ok;
        }

        /// A request that this node sent failed. This is the last callback for `request_id`.
        virtual void OnPeerRequestError(std::uint64_t request_id, const RequestError& error)
        {
            (void)request_id;
            (void)error;
        }

        /// An outbound or accepted peering session finished its handshake.
        virtual void OnPeerUp(std::uint64_t session_id) { (void)session_id; }

        /// A peering session disconnected.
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
