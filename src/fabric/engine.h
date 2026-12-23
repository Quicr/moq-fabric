// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <moq/fabric/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "forwarding_base.h"
#include "messages/data_header.h"
#include "peer_session.h"
#include "quic_transport.h"

namespace moq::fabric {

    /**
     * @brief Internal fabric engine
     *
     * @details Peer sessions call this directly. The public PeerManager forwards the application API here.
     */
    class Engine
    {
      public:
        friend class PeerSession;

        explicit Engine(Config config);
        ~Engine();

        void SetDelegate(Delegate* delegate);

        void NodeReceived(PeerSessionId peer_session_id, const NodeInfo& node_info, bool withdraw);
        void SubscribeInfoReceived(PeerSessionId peer_session_id,
                                    SubscribeInfo& subscribe_info,
                                    bool withdraw,
                                    bool ignore_sequence = false);
        /// source_gone withdraws the announce from every session. The source has left the node
        /// table, so one session's copy is not the whole advertisement.
        void AnnounceInfoReceived(PeerSessionId peer_session_id,
                                  const AnnounceInfo& announce_info,
                                  bool withdraw,
                                  bool source_gone = false);

        void SessionChanged(PeerSessionId peer_session_id,
                            PeerSession::StatusValue status,
                            const NodeInfo& remote_node_info);

        void ForwardPeerData(PeerSessionId peer_session_id,
                             bool is_new_stream,
                             uint64_t stream_id,
                             DataHeader data_header,
                             std::shared_ptr<const std::vector<uint8_t>> data,
                             uint64_t data_offset,
                             SendFlags eflags,
                             int open_attempts = 0,
                             bool egress_retry = false);

        void Announce(const TrackName& name, Announcement kind, Encoding encoding, bool withdraw = false);
        void Subscribe(const TrackName& name, const SubscribeParams& params);
        void UpdateSubscribe(const TrackName& name, const SubscribeParams& params);
        void Unsubscribe(TrackKey track);

        NodeChannelResult CreateNodeChannel(NodeIdValueType node_id, DataType type, uint8_t priority, uint32_t ttl_ms);
        NodeChannelStatus CloseNodeChannel(std::uint64_t channel_id, bool reset);
        NodeChannelStatus SendToNodeChannel(std::uint64_t channel_id, std::shared_ptr<const std::vector<uint8_t>> data);

        /// The peer sent STOP_SENDING for a stream this node opened toward it.
        void EgressStopped(PeerSessionId peer_session_id, uint64_t stream_id);

        /// How long a node channel SNS stays advertised after its last channel closes. Bytes of a
        /// short channel can arrive after the withdraw would, and the next hop would hold them.
        static constexpr std::chrono::seconds kChannelSnsLinger{ 10 };

        std::set<NodeIdValueType> GetOriginNodeId(FullName full_name);

        /// Other nodes that announced the track, or else the longest namespace announced over it.
        std::vector<NodeIdValueType> OriginNodes(const TrackName& name);

        bool HasSubscribers(TrackKey track) const;

        void ForwardingBaseSyncPeer(PeerSession& peer_session);
        void SnsReceived(PeerSession& peer_session, const SubscribeNodeSet& sns, bool withdraw = false);

        /// No stream from the peer uses this SNS any more. Drops the SNS if the peer has withdrawn it.
        void SnsUnused(PeerSessionId peer_session_id, SubscribeNodeSetId sns);

        void CloseStream(PeerSessionId peer_session_id,
                         SubscribeNodeSetId sns,
                         uint64_t stream_id,
                         StreamClose flag,
                         bool channel = false);

        void EndSubgroup(TrackKey track, uint64_t group_id, uint64_t subgroup_id, bool reset = false);

        void SendData(TrackKey track,
                      uint8_t priority,
                      uint32_t ttl,
                      DataType type,
                      uint64_t group_id,
                      uint64_t subgroup_id,
                      std::shared_ptr<const std::vector<uint8_t>> data,
                      int open_attempts = 0);

        /// Copy of the current accepted and dialed sessions. Does not include withdrawn peers.
        std::vector<PeerSnapshot> Peers();

        /// Numeric node id assigned from the configured node id. Immutable after construction.
        std::uint64_t LocalNodeId() const { return node_info_.id; }

        PeerAdminResult AddPeer(const std::string& host,
                                std::uint16_t port,
                                std::optional<std::uint64_t> metric = std::nullopt);
        PeerAdminResult RemovePeer(const std::string& host, std::uint16_t port);
        PeerAdminResult RestartPeer(const std::string& host, std::uint16_t port);
        PeerAdminResult SetPeerMetric(const std::string& host, std::uint16_t port, std::uint64_t metric);

        /// Stop a dial's packet loop from the check thread. For a disconnect that runs on that loop.
        void StopLater(std::shared_ptr<QuicConnection> connection);

      private:
        /// Stop the loops queued by StopLater.
        void StopDeferred();
        void NewPeerConnection(const std::shared_ptr<QuicConnection>& connection);
        void PeerConnectionClosed(uint64_t session_id);
        void CheckThread(int interval_ms);
        void LoadSubscribeSequences();
        void SaveSubscribeSequences();
        /// Drops subscribes for a source that left the node table and forwards the withdrawal.
        void ForwardWithdrawnSource(PeerSessionId from, NodeIdValueType source);

        /// Forwards a same-sequence subscribe toward the track publisher. One hop, so a mesh
        /// does not circulate the replay. The publisher notifies its delegate and stops.
        void RelayLiveSubscribe(PeerSessionId from, SubscribeInfo& subscribe_info);
        bool CreatePeerSession(const std::string& host,
                               uint16_t port,
                               std::optional<std::uint64_t> metric = std::nullopt);
        void UpdateSessionMetric(const std::shared_ptr<PeerSession>& session, std::uint64_t metric);
        /// Run path selection again after a session metric changes and move subscribers whose next hop changed.
        void RecomputeBestPaths();
        /// Caller holds mutex_. Sends stored nodes, appending this session's path metric.
        void SendKnownNodes(PeerSession& peer_session);

        struct LocatedPeer
        {
            std::shared_ptr<PeerSession> session;
            PeerSessionId key{ 0 };
            bool inbound{ false };
            bool exact{ false };
        };

        std::vector<LocatedPeer> LocatePeers(const std::string& host, std::uint16_t port);
        /**
         * @brief Sessions an admin call on host:port acts on.
         * @details Sessions whose address matches the port exactly, dialed or accepted. Without one,
         *      every session accepted from that host, since an accepted session's port is the
         *      dialer's source port and not the port the admin call names.
         */
        std::vector<LocatedPeer> AdminTargets(const std::string& host, std::uint16_t port);
        /// The session's key in its map, or 0 when the map no longer holds it.
        PeerSessionId MapKey(const std::shared_ptr<PeerSession>& session);
        /**
         * @brief Lock the session for a retire or a dial
         * @details On the session's own packet thread the lock is only tried. The holder can be
         *      waiting on that thread to close the connection.
         */
        std::unique_lock<std::mutex> LockDial(const std::shared_ptr<PeerSession>& session);
        /// Caller holds the session's dial lock.
        void RetireSession(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key, bool erase);
        /// Caller holds the session's dial lock.
        void ReconnectDialed(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key);
        /// Dials the peer again and stores the session under its new id before the handshake starts.
        /// Caller holds the session's dial lock.
        void DialAgain(const std::shared_ptr<PeerSession>& session);
        void DialAfterInboundLoss(const std::string& remote_host);
        void EraseRedial(const std::string& host, std::uint16_t port);
        static std::string PeerAddressText(const std::string& host, std::uint16_t port);

        void PropagateNodeInfo(const NodeInfo& node_info, bool withdraw = false);
        void PropagateNodeInfo(PeerSessionId peer_session_id, const NodeInfo& node_info, bool withdraw = false);
        /// Throws std::invalid_argument when neither map holds the id. Takes mutex_, like FindPeerSession.
        std::shared_ptr<PeerSession> GetPeerSession(PeerSessionId peer_session_id);
        /// Null when neither map holds the id. Takes mutex_. Call it without either engine lock held.
        std::shared_ptr<PeerSession> FindPeerSession(PeerSessionId peer_session_id);

        using SessionList = std::vector<std::pair<PeerSessionId, std::shared_ptr<PeerSession>>>;
        /// Copy of the dialed sessions, then the accepted ones. Takes mutex_. Call it without either
        /// engine lock held.
        SessionList Sessions();

        /**
         * @brief Point new streams for one subscriber node at the peer now selected as best
         *
         * @details Caller does not hold the forwarding lock. Streams already open stay on the peer
         *      that opened them until they end.
         */
        void MoveSubscriberToBest(NodeIdValueType node_id);

        /// A new subgroup that found no live egress. Sent again when one becomes current.
        struct HeldPublish
        {
            uint8_t priority{ 0 };
            uint32_t ttl{ 0 };
            DataType type{ DataType::kNewStream };
            uint64_t group_id{ 0 };
            uint64_t subgroup_id{ 0 };
            std::shared_ptr<const std::vector<uint8_t>> data;
        };

        /// Caller holds info_base_->mutex_.
        void HoldPublish(TrackKey track, HeldPublish publish);
        /// Send objects held for these tracks. Takes and releases the forwarding lock.
        void ReplayHeldPublishes(const std::vector<TrackKey>& tracks);
        void MoveClientTrack(TrackKey track,
                             NodeIdValueType node_id,
                             const std::shared_ptr<PeerSession>& best,
                             const std::weak_ptr<PeerSession>& best_weak);
        void RetireClientEgress(TrackKey track, PeerSessionId session_id, NodeIdValueType moved_node);
        void MovePeerEgress(NodeIdValueType node_id,
                            const std::shared_ptr<PeerSession>& best,
                            const std::weak_ptr<PeerSession>& best_weak);
        bool OtherSubscriberUses(const std::shared_ptr<PeerSession>& session,
                                 TrackKey track,
                                 NodeIdValueType except_node);
        void ReleaseDrainedClient(TrackKey track, PeerSessionId session_id);
        void ReleaseDrainedPeerEgress(PeerSessionId ingress_id, SubscribeNodeSetId sns, PeerSessionId egress_id);
        void DropIngressSns(PeerSessionId ingress_id, SubscribeNodeSetId sns);

        static void CloseFibStreams(ForwardingBase::FibEntry& entry);
        /// Tell the delegate that streams delivered from a purged session will not close on their own.
        void ClosePurgedStreams(const ForwardingBase::SessionPurge& purged);

        /// One node channel this node created.
        struct NodeChannel
        {
            /// Stream bytes, header included, that must be transmitted by `deadline`.
            struct Unsent
            {
                std::uint64_t end_offset{ 0 };
                std::chrono::steady_clock::time_point deadline;
            };

            NodeIdValueType node_id{ 0 };
            uint8_t priority{ 0 };
            uint32_t ttl_ms{ 0 };
            std::shared_ptr<PeerSession> session;
            PeerSessionId session_id{ 0 };
            /// Null until CreateStream finishes on the connection thread.
            std::shared_ptr<QuicStream> stream;
            /// Bytes from SendToNodeChannel before the stream was opened.
            std::vector<std::shared_ptr<const std::vector<uint8_t>>> pending;
            /// CloseNodeChannel ran while the stream was opening.
            bool closing{ false };
            bool reset{ false };
            std::uint64_t queued_bytes{ 0 };
            std::deque<Unsent> unsent;
        };

        /// Node channel SNS on one session, shared by the channels to one node.
        struct ChannelSnsUse
        {
            std::weak_ptr<PeerSession> session;
            std::size_t channels{ 0 };
            std::chrono::steady_clock::time_point idle_since;
        };

        /// A channel that is gone. The delegate is told when `notify` is set.
        struct ClosedChannel
        {
            std::uint64_t channel_id{ 0 };
            NodeIdValueType node_id{ 0 };
            bool notify{ false };
        };

        void OpenChannelStream(std::uint64_t channel_id,
                               const std::shared_ptr<PeerSession>& session,
                               std::shared_ptr<std::vector<uint8_t>> header);
        /// Caller holds channel_mutex_. Drops the channel and its use of the SNS.
        void EraseChannel(std::map<std::uint64_t, NodeChannel>::iterator it);
        void NotifyChannelsClosed(const std::vector<ClosedChannel>& closed);
        /// Reset channels this node created on a session that went away, and close the other side of
        /// channel hops forwarded through it.
        void CloseSessionChannels(PeerSessionId session_id,
                                  const std::shared_ptr<PeerSession>& session,
                                  const ForwardingBase::SessionPurge& purged);
        /// Withdraw node channel SNS entries idle past kChannelSnsLinger.
        void ExpireChannelSns(std::chrono::steady_clock::time_point now);
        void ChannelTtlThread();

        Delegate* LoadDelegate() const { return delegate_.load(std::memory_order_acquire); }

        std::atomic<bool> stop_{ false };
        /// New subgroups skipped because every egress was drained or the stream open failed.
        /// Touched only while info_base_->mutex_ is held.
        std::map<TrackKey, std::vector<HeldPublish>> held_publish_;

        /// Calls the delegate for subscribe_events_, oldest first, with `ib_lock` released. Returns at once
        /// when another thread is already doing so: that thread also reports the new events.
        void ReportSubscribeEvents(std::unique_lock<std::recursive_mutex>& ib_lock);

        /// Subscribe callbacks to make, in the order of the table changes. Guarded by info_base_->mutex_.
        std::deque<std::function<void(Delegate&)>> subscribe_events_;
        bool reporting_subscribes_{ false };
        std::mutex mutex_;
        std::shared_ptr<ForwardingBase> info_base_;
        std::atomic<Delegate*> delegate_{ nullptr };
        Config config_;
        NodeInfo node_info_;

        std::map<PeerSessionId, std::shared_ptr<PeerSession>> server_peer_sessions_;
        std::map<PeerSessionId, std::shared_ptr<PeerSession>> client_peer_sessions_;

        /// Accepted peers to dial if their inbound session closes. The value is the session metric.
        std::map<std::pair<std::string, std::uint16_t>, std::optional<std::uint64_t>> inbound_redial_;

        struct PendingDial
        {
            std::string host;
            std::uint16_t port{ 0 };
            std::optional<std::uint64_t> metric;
        };

        /// Redials waiting for the check thread, so a close callback does not dial inline.
        std::vector<PendingDial> pending_dials_;
        // Parentheses stop a Windows max macro from rewriting this call.
        PeerSessionId next_placeholder_{ (std::numeric_limits<PeerSessionId>::max)() };

        /// Guards channels_ and channel_sns_. Take info_base_->mutex_ first when both are held.
        /// Not held across a call that waits on a packet thread.
        std::mutex channel_mutex_;
        std::condition_variable channel_cv_;
        std::map<std::uint64_t, NodeChannel> channels_;
        std::map<std::pair<PeerSessionId, NodeIdValueType>, ChannelSnsUse> channel_sns_;

        /// Dial loops to stop. Not guarded by mutex_: a map erase under mutex_ can run ~PeerSession, which disconnects.
        std::mutex stop_later_mutex_;
        std::vector<std::shared_ptr<QuicConnection>> stop_later_;

        std::shared_ptr<QuicEndpoint> server_endpoint_;
        std::thread check_thr_;
        std::thread channel_ttl_thr_;
    };

} // namespace moq::fabric
