// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#pragma once

#include "common.h"
#include "peer_session.h"
#include "fabric/messages/subscribe_info.h"

#include "quic_transport.h"
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace moq::fabric {

    /// Last epoch and sequence this source sent for one track's subscribe, or for one kind of its
    /// announce. Not a credential.
    struct SavedSubscribeSequence
    {
        TrackKey track;
        std::uint16_t epoch{ 0 };
        std::uint16_t seq{ 0 };
        /// 0 for a subscribe. For an announce, the kind: 1 for a namespace, 2 for a track.
        std::uint8_t announce{ 0 };
    };

    /**
     * @brief Forwarding information base
     * @details Computed subscribe and announcements are added and maintained
     */
    class ForwardingBase
    {
      public:
        ForwardingBase() = default;
        virtual ~ForwardingBase() = default;

        /// What changed when a node advertisement was stored.
        struct NodeAddResult
        {
            /// The peering session selected for this node changed.
            bool best_changed{ false };
            /// The selected session is the same and the advertisement it carries changed.
            bool best_info_changed{ false };
        };

        /**
         * @brief Add or update node in the info base
         * @details This will add or update a node in the info base. Upon update, other tables
         *   will be updated to compute the best node based on change.
         */
        NodeAddResult AddNode(std::shared_ptr<PeerSession> peer_session, const NodeInfo& node_info);

        /**
         * @brief Remove node from the info base
         */
        /// Drops the path to `node_id` learned on `peer_session_id`. Returns true when another
        /// session still reaches that node. A node with no remaining path starts the subscribe
        /// sequence retention interval.
        bool RemoveNode(PeerSessionId peer_session_id, NodeIdValueType node_id);

        /// One ingress stream whose objects were delivered to the local subscriber.
        struct DeliveredStream
        {
            TrackKey track;
            /// Stream id given to the delegate. Unique across all sessions for the life of this node.
            std::uint64_t local_stream_id{ 0 };
            /// A node channel rather than a track stream. `track` is unset for a channel.
            bool channel{ false };
            NodeIdValueType source_node_id{ 0 };
        };

        /// A node channel stream this relay forwards from one session to another.
        struct ChannelHop
        {
            PeerSessionId ingress_id{ 0 };
            SubscribeNodeSetId sns_id{ 0 };
            std::uint64_t ingress_stream_id{ 0 };
            PeerSessionId egress_id{ 0 };
            std::uint64_t egress_stream_id{ 0 };
        };

        /// Nodes that were reached only through the purged session, with the advertisement to withdraw.
        struct SessionPurge
        {
            std::vector<NodeIdValueType> gone;
            std::vector<NodeInfo> nodes;
            /// Local streams from this session. It is gone, so they will not receive a QUIC close.
            std::vector<DeliveredStream> streams;
            /// Channel hops that entered or left through this session. The other side has to be closed.
            std::vector<ChannelHop> channel_hops;
        };

        /// A stream id for the delegate that no other ingress stream has used.
        std::uint64_t NextLocalStreamId();

        /// Remember an ingress stream delivered to the local subscriber under `local_stream_id`.
        /// Returns false when that session's forwarding state is already gone, so the caller closes it now.
        bool NoteLocalStream(PeerSessionId session_id,
                             std::uint64_t stream_id,
                             TrackKey track,
                             std::uint64_t local_stream_id);
        bool NoteLocalStream(PeerSessionId session_id, std::uint64_t stream_id, const DeliveredStream& stream);

        /// Mark a new inbound channel whose first delegate callback is about to run.
        void BeginChannelDelivery(std::uint64_t local_stream_id);

        /// Close a channel whose first delegate callback is still running. NoteLocalChannel reports it.
        /// Returns false when no first callback is running for that id.
        bool CloseDeliveringChannel(std::uint64_t local_stream_id);

        enum class ChannelNote
        {
            kRecorded,
            kSessionGone, ///< The session's forwarding state is gone. The caller closes the channel now.
            kClosed,      ///< The delegate closed it during its first callback. The caller stops the sender.
        };

        /// End the first delivery of an inbound channel and record it unless it was closed or its session is gone.
        ChannelNote NoteLocalChannel(PeerSessionId session_id, std::uint64_t stream_id, const DeliveredStream& stream);

        /// Forget an inbound channel by the id given to the delegate.
        /// Returns the ingress session and QUIC stream id when the channel was recorded.
        std::optional<std::pair<PeerSessionId, std::uint64_t>> ForgetLocalChannel(std::uint64_t local_stream_id);

        /// Local stream id for an ingress stream, or nullopt when it is not recorded.
        std::optional<std::uint64_t> LocalStreamId(PeerSessionId session_id, std::uint64_t stream_id) const;

        /// The ingress stream closed. A later purge of the session must not close it again.
        /// Returns the stream when it was recorded.
        std::optional<DeliveredStream> ForgetLocalStream(PeerSessionId session_id, std::uint64_t stream_id);

        /**
         * @brief Drop forwarding state installed by one peering session
         *
         * @return Nodes that were reached only through this session
         */
        SessionPurge PurgePeerSessionInfo(PeerSessionId peer_session_id);

        /**
         * @brief Add or update subscribe in the info base
         *
         * @details Accepts the update only when its sequence is newer than the stored one, or when
         *      no sequence is stored. The unsigned distance `(received - stored) mod 65536` is
         *      newer for 1 through 32767, so 0 is newer than 65535. An equal or older sequence is
         *      a delayed update and is ignored.
         *
         * @returns True when the subscribe was stored
         */
        bool AddSubscribe(const SubscribeInfo& subscribe_info);

        /// True when this advertisement is the subscribe already installed for that source.
        /// A restarted session replays that advertisement. An older sequence is not live.
        bool IsLiveSubscribe(const SubscribeInfo& subscribe_info) const;

        /**
         * @brief Remove subscribe from the info base
         *
         * @details The sequence number is kept so a delayed advertisement cannot restore the entry.
         *      `force` removes the entry when the source has left the node table and the sequence
         *      is not newer. The stored sequence is still kept.
         *
         * @returns True if the subscribe was removed
         */
        bool RemoveSubscribe(const SubscribeInfo& subscribe_info, bool force = false);

        /// How long a sequence is kept after its source leaves the node table. Not negotiated.
        static constexpr std::chrono::seconds kSubscribeSeqRetention{ 30 };

        /// The local node keeps its own sequences until the process restarts. Remote retention does not apply.
        void SetLocalNode(NodeIdValueType node_id);

        /// The source left the node table. Sequences for that source expire after kSubscribeSeqRetention.
        void NoteSourceUnreachable(NodeIdValueType source, std::chrono::steady_clock::time_point now);

        /// The source is reachable again. Reachability does not cancel retention and does not move
        /// its deadline. A greater sequence in the same epoch is what cancels it.
        void NoteSourceReachable(NodeIdValueType source);

        /// Drops sequences whose retention interval has ended. An announce's sequence stays while the
        /// announce is stored.
        void ExpireSubscribeSequences(std::chrono::steady_clock::time_point now);

        /// Greatest sequence accepted for this source and track, after applying retention.
        std::optional<std::uint16_t> StoredSequence(TrackKey track, NodeIdValueType source);

        /// Epoch of the retained counter, after applying retention.
        std::optional<std::uint16_t> StoredEpoch(TrackKey track, NodeIdValueType source);

        /// Restores a counter learned before this process started. Does not install a subscribe.
        void SeedSequence(TrackKey track, NodeIdValueType source, std::uint16_t seq, std::uint16_t epoch = 0);

        /// Restores an announce counter learned before this process started. `kind` is 1 for a
        /// namespace and 2 for a track. Does not install an announce.
        void SeedAnnounceSequence(TrackKey track,
                                  NodeIdValueType source,
                                  std::uint8_t kind,
                                  std::uint16_t seq,
                                  std::uint16_t epoch = 0);

        /// Counters this node has stored for the subscribes and announces of `source`.
        std::vector<SavedSubscribeSequence> SequencesFor(NodeIdValueType source);

        /**
         * @brief Has Subscribers
         * @details Method to check if there are active peer subscribers
         * @returns True to indicate there are peer subscribers, false to indicate no peer subscribers
         */
        bool HasSubscribers(const SubscribeInfo& subscribe_info);

        /**
         * @brief Gets subscribe information
         * @details Get the subscribe information for a track and source node id
         *
         * @param track                     Scope and full-name hash of the client manager subscription
         * @param src_node_id               Source node ID for the subscribe info
         *
         * @return SubscribeInfo detailing for the matching subscribe, nullopt if not found
         */
        std::optional<SubscribeInfo> GetSubscribe(TrackKey track, NodeIdValueType src_node_id);

        /**
         * @brief Add or update an announce in the info base
         *
         * @details A local publish uses the single-argument form. A peer advertisement names
         *      the session that carried it. The same announce on another session stays one
         *      entry, and a second copy does not count as new. A peer advertisement is compared
         *      with the stored sequence for its source and kind, as a subscribe is. A newer one
         *      replaces the sessions that carried the older one. An equal one adds its session,
         *      unless that sequence was withdrawn. An older one, or one from another epoch, is
         *      ignored.
         *
         * @returns True if this announcement kind was not stored before, or the advertisement is newer
         */
        bool AddAnnounce(const AnnounceInfo& announce_info);
        bool AddAnnounce(const AnnounceInfo& announce_info, PeerSessionId session_id);

        /**
         * @brief Remove an announce from the info base
         *
         * @details The single-argument form drops the kind from every session, which is what a
         *      local unpublish and a gone source use. The session overload compares the sequence.
         *      A newer one is the origin's withdrawal: the kind goes from every session, and the
         *      sequence is kept so an older advertisement cannot restore it. An equal one is from a
         *      relay that no longer reaches the source. It drops only that peer's advertisement,
         *      and the kind stays while another session still carries it. An older one is ignored.
         *
         * @returns True if the announcement kind was removed
         */
        bool RemoveAnnounce(const AnnounceInfo& announce_info);
        bool RemoveAnnounce(const AnnounceInfo& announce_info, PeerSessionId session_id);

        /// Sets the epoch and sequence of this node's next message about its own announce. Adding or
        /// removing the kind moves the sequence on. A repeat of the current state carries the
        /// current sequence. Called before the AddAnnounce or RemoveAnnounce it describes.
        void NextAnnounceSequence(AnnounceInfo& announce_info, bool withdraw);

        /// One message for each kind of a stored announce, with the sequence stored for that kind.
        /// An empty track name hashes the same as its namespace, so one record can hold both kinds.
        /// The track goes first so a peer that keeps only the first message still has somewhere to
        /// deliver objects.
        std::vector<AnnounceInfo> AnnounceMessages(const AnnounceInfo& stored);

        /**
         * @brief Forget announces carried by a session that disconnected
         *
         * @details Kinds that no remaining session carries stay stored. The next explicit
         *      withdraw, or the source leaving the node table, removes them. A flap then
         *      does not unpublish a track the application still has.
         */
        void DetachAnnounceSession(PeerSessionId session_id);

        /// Drop every announce learned from a peer. Announces this node published stay.
        void DropLearnedAnnounces(NodeIdValueType self);

        /**
         * @brief Get matching (prefix matched) announce source node Ids
         *
         * @details Will return the node ids of the o-relay(s) that have publishers that prefix match
         *      the namespace. If name has value, then the name will be used to return a full match on
         *      namespace and name. If exact is true, then the only node ids return will be exact match
         *      on namespace and name. If exact is false, then node ids will be returned matching
         *      the name_space as a prefix lookup.
         *
         * @param scope_id         Only announces in this scope match
         * @param name_space        Namespace or prefix namespace used to prefix match announces to find ids
         * @param name              Zero len if no name. If present, the name_space and name will be used
         * @param exact             True to indicate full namespace and name match. Name MUST be defined
         *                          False indicates return all matching name_space when name is not an exact match
         *
         * @returns a set of announce source node Ids
         */
        std::set<NodeIdValueType> GetAnnounceIds(ScopeId scope_id,
                                                 NameSpace name_space,
                                                 std::vector<uint8_t> name,
                                                 bool exact);

        /// Source nodes that announced exactly `name_space` as a namespace. An empty-name track
        /// announce shares the record but is not included.
        std::set<NodeIdValueType> GetNamespaceAnnounceIds(ScopeId scope_id, const NameSpace& name_space);

        /**
         * @brief Gets the best peer session for given node id
         */
        std::weak_ptr<PeerSession> GetBestPeerSession(NodeIdValueType node_id);

        /**
         * @brief Selects and updates the best peer session to use for given node id
         * @details Implements the selection algorithm to find the best peering session
         *   to reach the node.
         *
         * @return True if node is better and updated, False if not
         */
        bool SelectBestNode(NodeIdValueType node_id);

        /**
         * @brief Tracks currently forwarded on each peering session
         *
         * @details subscribe_tracks counts tracks this relay is sending to that session. publishes
         *      counts tracks arriving from that session that are forwarded onward. active_streams counts
         *      object streams this relay currently holds open toward that session. Session id 0 is
         *      the local client path and is omitted.
         */
        struct SessionForwardingCounts
        {
            std::uint64_t subscribe_tracks{ 0 };
            std::uint64_t publishes{ 0 };
            std::uint64_t active_streams{ 0 };
        };

        std::map<PeerSessionId, SessionForwardingCounts> ForwardingCountsBySession() const;

        struct NodeItem
        {
            std::weak_ptr<PeerSession> peer_session;
            NodeInfo node_info;
        };

        /**
         * @brief Table of nodes (all received node info), indexed by node id and peer session id
         * @details Nodes are inserted into the node map/table by peer session id. Duplicates by peer
         *    session id are replaced with the most current one.  Upon inserting into this map, the nodes_best_
         *    and nodes_by_peer_session_ maps will be updated.
         */
        std::map<std::pair<NodeIdValueType, PeerSessionId>, NodeItem> nodes_;

        /**
         * @brief Best selected peer session for node id
         * @details Indexed by node id. This is updated whenever the nodes_ table is
         *    updated. This map establishes a data-plane to reach a given node via the best
         *    peering session.
         */
        std::unordered_map<NodeIdValueType, std::weak_ptr<PeerSession>> nodes_best_;

        std::map<TrackKey, std::map<NodeIdValueType, SubscribeInfo>> subscribes_;

        /**
         * @brief Identity of one egress stream held by a forwarding entry
         *
         * @details Client entries use `a` as the group id and `b` as the subgroup id. Peer entries use `a` as
         *      the ingress QUIC stream id and leave `b` at 0. Those two maps do not share entries.
         */
        struct StreamKey
        {
            uint64_t a{ 0 };
            uint64_t b{ 0 };

            friend bool operator==(const StreamKey& lhs, const StreamKey& rhs) noexcept
            {
                return lhs.a == rhs.a && lhs.b == rhs.b;
            }
        };

        struct StreamKeyHash
        {
            std::size_t operator()(const StreamKey& key) const noexcept
            {
                const auto h1 = std::hash<uint64_t>{}(key.a);
                const auto h2 = std::hash<uint64_t>{}(key.b);
                return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
            }
        };

        struct FibEntry
        {
            uint64_t update_ref{ 0 }; ///< Random reference number to detect if entry was updated or not

            /**
             * @brief Egress stream for each forwarded flow
             *
             * @details The transport hands out stream handles rather than IDs, and holding one keeps the
             *      stream usable for as long as objects are being forwarded onto it. See StreamKey for how
             *      each map identifies a flow.
             */
            std::unordered_map<StreamKey, std::shared_ptr<QuicStream>, StreamKeyHash> streams;

            SubscribeNodeSetId out_sns_id; ///< Egress SNS ID
            decltype(nodes_best_)::mapped_type peer_session;
            uint64_t track_fullname_hash{ 0 };

            /**
             * @brief Keep this egress only for streams already open
             *
             * @details A better peer has been chosen for the subscribers this entry was carrying.
             *      Objects on streams already in `streams` stay on this peer until each stream ends.
             *      New streams and datagrams use the new peer. The entry is removed once it is Idle().
             */
            bool drain{ false };

            /// Egress stream whose CreateStream is posted and not in `streams` yet.
            /// `close` is set when the subgroup or ingress stream ends during that gap.
            /// `pending` holds bytes that arrived before the stream was inserted.
            struct OpeningStream
            {
                bool close{ false };
                bool reset{ false };
                std::vector<std::shared_ptr<std::vector<uint8_t>>> pending;
            };

            std::unordered_map<StreamKey, OpeningStream, StreamKeyHash> opening;

            void ArmOpen(StreamKey key) { opening.try_emplace(key); }

            /// No stream is open or being opened.
            bool Idle() const { return streams.empty() && opening.empty(); }

            /// @return True when the bytes should be sent and the stream then closed.
            ///         `pending` receives object bytes that arrived while the stream was opening.
            bool ConsumeOpen(StreamKey key,
                             bool& reset,
                             std::vector<std::shared_ptr<std::vector<uint8_t>>>* pending = nullptr)
            {
                const auto it = opening.find(key);
                if (it == opening.end()) {
                    reset = false;
                    return false;
                }
                const bool close = it->second.close;
                reset = it->second.reset;
                if (pending != nullptr) {
                    *pending = std::move(it->second.pending);
                }
                opening.erase(it);
                return close;
            }

            /// Queue bytes that belong to a stream whose CreateStream has not finished.
            bool QueueDuringOpen(StreamKey key, std::shared_ptr<std::vector<uint8_t>> bytes)
            {
                const auto it = opening.find(key);
                if (it == opening.end()) {
                    return false;
                }
                it->second.pending.push_back(std::move(bytes));
                return true;
            }

            void DeferClose(StreamKey key, bool reset)
            {
                const auto it = opening.find(key);
                if (it == opening.end()) {
                    return;
                }
                it->second.close = true;
                if (reset) {
                    it->second.reset = true;
                }
            }
        };

        /**
         * @brief Client forwarding information base (table)
         * @details Client published objects uses this map to forward the objects to
         *   peers based on peer subscribes and best peer to reach the subscribing node. This map
         *   is updated by peering manager on peer received subscribes when relay has local
         *   announcement matching the subscribe
         *
         *   Key is the track and the egress peer session id
         */
        std::map<std::pair<TrackKey, PeerSessionId>, FibEntry> client_fib_;

        /**
         * @brief Peer forwarding information base (table)
         * @details Peer receives subscribe node sets (SNS) via control channel. The SNS has a session scope
         *   ID that is set by the sender of data objects. Upon receiving the data object the
         *   SNS ID is looked up to forward data to other peers using an egress SNS ID for that peer session.
         *   A session Id=0 and SNS ID=0 indicates that this relay has a client that is interested and that
         *   the object should be sent to the client manager to fan out the data to subscribers.
         *
         *   Key is the ingress peer session id and sns id. Value is the egress peer session id and fib entry
         */
        std::map<std::pair<PeerSessionId, SubscribeNodeSetId>, std::map<PeerSessionId, FibEntry>> peer_fib_;

        /// Keys of peer_fib_ that the peer has withdrawn while streams from it still used them.
        std::set<std::pair<PeerSessionId, SubscribeNodeSetId>> withdrawn_sns_;

        /**
         * @brief State map of announces received
         *
         * @details State map tracks both PUBLISH and PUBLISH_NAMESPACE. Name does not have to be defined.
         */
        std::map<TrackKey, std::map<NodeIdValueType, AnnounceInfo>> announces_;

        /**
         * @brief State map of prefix matchable tuple hashes to full announce namespace/name hash
         *
         * @details Announces are indexed by the full hash of all tuples and name. In order to
         *      do prefix matching, each tuple needs to be evaulated from first to last.  Using a hash
         *      of the tuple results in a complex nested map with varialble number of tuple (sub maps).  This
         *      degrades performance and memory.  This second map is used for fast lookup supporting prefix
         *      matching by hashing each tuple using the combined hash of the previous tuples.  This produces
         *      a flat table of namespace tuple hashes that can be looked up using O(1) to find the prefix hash
         *      that matches the lookup prefix hash.  The vaule is a set of full hash values to be used
         *      to find in the announces_ state map. Keyed by scope first, so a prefix matches only inside one scope.
         */
        std::map<std::pair<ScopeId, std::uint64_t>, std::set<TrackKey>> prefix_lookup_announces_;

        /**
         * @brief Nodes by peer session id
         * @details This map is updated whenever nodes_ is updated. It's used when cleaning up the other node tables
         *   on peer disconnect/cleanup.
         */
        std::map<PeerSessionId, std::set<NodeIdValueType>> nodes_by_peer_session_;

        /// Ingress streams delivered locally, by session id then QUIC stream id.
        std::map<PeerSessionId, std::map<std::uint64_t, DeliveredStream>> local_streams_;
        /// Inbound channels in their first delegate callback, and whether the delegate closed them.
        std::map<std::uint64_t, bool> delivering_channels_;

        /// Forwarded node channel streams, by egress session and egress QUIC stream id. A stop sending
        /// on the egress stream is passed back to the ingress stream through this table.
        std::map<std::pair<PeerSessionId, std::uint64_t>, ChannelHop> channel_hops_;
        std::uint64_t next_local_stream_id_{ 1 };
        // Recursive so a callback on the network thread can re-enter while a forwarding update holds it.
        // Two relays on one node run on different QUIC threads and both update these tables.
        mutable std::recursive_mutex mutex_;

      private:
        struct SequenceRecord
        {
            std::uint16_t epoch{ 0 };
            std::uint16_t seq{ 0 };
            /// True after a source withdrawal. An equal advertisement must not restore that entry.
            /// A session drop clears the entry and leaves this false so the same sequence can resume.
            bool withdrawn{ false };
            std::optional<std::chrono::steady_clock::time_point> discard_at;
        };

        /// Sessions currently advertising an announce, and kinds whose sessions have all gone.
        struct AnnounceCarriers
        {
            std::map<PeerSessionId, uint8_t> sessions;
            uint8_t detached{ 0 };
        };

        bool StoreAnnounce(const AnnounceInfo& announce_info, std::optional<PeerSessionId> session_id);
        bool ClearAnnounce(const AnnounceInfo& announce_info, std::optional<PeerSessionId> session_id);
        void IndexAnnouncePrefix(const AnnounceInfo& announce_info);
        void UnindexAnnouncePrefix(const AnnounceInfo& announce_info);

        static std::vector<std::size_t> PrefixHashNamespaceTuples(const NameSpace& name_space);
        void NoteSourceUnreachableUnlocked(NodeIdValueType source, std::chrono::steady_clock::time_point now);
        void NoteSourceReachableUnlocked(NodeIdValueType source);
        void ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::time_point now);

        NodeIdValueType local_node_id_{ 0 };
        std::map<std::pair<TrackKey, NodeIdValueType>, SequenceRecord> subscribe_seq_;
        /// Sequences of announces, by track, source, and kind. A withdrawal's sequence outlives
        /// the announce.
        std::map<std::tuple<TrackKey, NodeIdValueType, uint8_t>, SequenceRecord> announce_seq_;
        /// Peer sessions that advertised each announce. A local publish has no entry, so a
        /// peer withdraw cannot erase it. Keyed like announces_.
        std::map<TrackKey, std::map<NodeIdValueType, AnnounceCarriers>> announce_carriers_;
    };

    /// Writes scopes, track hashes, epochs, and sequence numbers. The file holds no credentials and no certificate.
    bool SaveSubscribeSequenceFile(const std::filesystem::path& path,
                                   const std::vector<SavedSubscribeSequence>& rows);

    /// Empty when the file is missing or unreadable. A readable file is returned at any age.
    /// The source still has the counter and continues from it. A version 1 file has no epoch and loads as epoch 0.
    /// Versions 1 and 2 have no scope and load as scope 0. Versions before 4 hold only subscribes.
    std::vector<SavedSubscribeSequence> LoadSubscribeSequenceFile(const std::filesystem::path& path);

}