// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <moq/fabric/types.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "forwarding_base.h"
#include "messages/data_header.h"
#include "messages/request.h"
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
                             int open_attempts = 0);

        void Announce(const TrackName& name, Announcement kind, Encoding encoding, bool withdraw = false);
        void Subscribe(const TrackName& name, const SubscribeParams& params);
        void UpdateSubscribe(const TrackName& name, const SubscribeParams& params);
        void Unsubscribe(TrackKey track);

        std::optional<std::uint64_t> RequestTrackStatus(const TrackName& name);
        void AnswerTrackStatus(const PeerRequest& request, const TrackStatusOk& ok);
        void RejectRequest(const PeerRequest& request, const RequestError& error);

        std::optional<std::uint64_t> Fetch(const TrackName& name, const FetchParams& params);
        void CancelFetch(std::uint64_t request_id);
        void AcceptFetch(const PeerRequest& request, const FetchOk& ok);
        bool SendFetchData(const PeerRequest& request, std::shared_ptr<const std::vector<uint8_t>> data);
        void EndFetch(const PeerRequest& request, bool reset);

        /// A request or response arrived, header included. It goes to the delegate here, or on unchanged
        /// toward its destination.
        void RoutedMessageReceived(MsgType type, std::span<const uint8_t> message);

        /// Bytes of a fetch stream. They go to the delegate here, or on toward the requester.
        void ForwardFetchData(PeerSessionId peer_session_id,
                              bool is_new_stream,
                              uint64_t stream_id,
                              const DataHeader& data_header,
                              std::shared_ptr<const std::vector<uint8_t>> data,
                              uint64_t data_offset);
        void CloseFetchStream(PeerSessionId peer_session_id,
                              uint64_t stream_id,
                              const DataHeader& data_header,
                              StreamClose flag);

        bool HasSubscribers(TrackKey track) const;

        void ForwardingBaseSyncPeer(PeerSession& peer_session);
        void SnsReceived(PeerSession& peer_session, const SubscribeNodeSet& sns, bool withdraw = false);

        void CloseStream(PeerSessionId peer_session_id,
                         SubscribeNodeSetId sns,
                         uint64_t stream_id,
                         TrackKey track,
                         StreamClose flag);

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

      private:
        void NewPeerConnection(const std::shared_ptr<QuicConnection>& connection);
        void PeerConnectionClosed(uint64_t session_id);
        void CheckThread(int interval_ms);
        void LoadSubscribeSequences();
        void SaveSubscribeSequences();

        /// Send a request or response on the session selected for `dest`. False when `dest` is unreachable.
        bool SendRouted(NodeIdValueType dest, std::vector<uint8_t> msg);
        /// End a request that this node sent. False when it has already ended, or when `error` is held for a
        /// running callback.
        bool TakeRequest(std::uint64_t request_id, const RequestError* error = nullptr);
        /// Fail requests whose deadline passed or whose target left the node table.
        void ExpireRequests(std::chrono::steady_clock::time_point now);
        void SendFetchCancel(NodeIdValueType target, std::uint64_t request_id);
        /// Open a fetch stream toward its requester and write `first` on it. A failed open ends the fetch.
        void OpenFetchStream(const PeerRequest& request,
                             const std::shared_ptr<PeerSession>& session,
                             uint8_t priority,
                             std::shared_ptr<std::vector<uint8_t>> first);
        /// End fetches that used this session, as the requester, the publisher, or a relay.
        void PurgeFetches(PeerSessionId session_id);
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
        void RetireSession(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key, bool erase);
        void ReconnectDialed(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key);
        void DialAfterInboundLoss(const std::string& remote_host);
        void EraseRedial(const std::string& host);
        static std::string PeerAddressText(const std::string& host, std::uint16_t port);

        void PropagateNodeInfo(const NodeInfo& node_info, bool withdraw = false);
        void PropagateNodeInfo(PeerSessionId peer_session_id, const NodeInfo& node_info, bool withdraw = false);
        std::shared_ptr<PeerSession> GetPeerSession(PeerSessionId peer_session_id);
        /// Null when neither map holds the id. Takes mutex_. Call it without either engine lock held.
        std::shared_ptr<PeerSession> FindPeerSession(PeerSessionId peer_session_id);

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

        /// One egress stream, with the bytes and the close that arrived while it was opening.
        struct EgressStream
        {
            std::shared_ptr<QuicStream> stream;
            std::vector<std::shared_ptr<std::vector<uint8_t>>> pending;
            bool close{ false };
            bool reset{ false };
        };

        /**
         * @brief Open a stream and record it in the forwarding entry that `entry` returns
         *
         * @details Caller is on the session's connection thread and does not hold the forwarding lock.
         *      `entry` runs under that lock. The stream is null when the open failed or `entry` returned null.
         */
        EgressStream OpenEgressStream(PeerSession& session,
                                      uint8_t priority,
                                      ForwardingBase::StreamKey key,
                                      const std::function<ForwardingBase::FibEntry*()>& entry);

        /// Send `data`, then the bytes queued during the open, then the close recorded during it.
        static void WriteEgressStream(PeerSession& session,
                                      uint8_t priority,
                                      uint32_t ttl,
                                      const SendFlags& eflags,
                                      EgressStream& egress,
                                      std::shared_ptr<std::vector<uint8_t>> data);

        static void CloseFibStreams(ForwardingBase::FibEntry& entry);
        /// Tell the delegate that streams delivered from a purged session will not close on their own.
        void ClosePurgedStreams(PeerSessionId session_id, const ForwardingBase::SessionPurge& purged);

        Delegate* LoadDelegate() const { return delegate_.load(std::memory_order_acquire); }

        std::atomic<bool> stop_{ false };
        /// New subgroups skipped because every egress was drained or the stream open failed.
        /// Touched only while info_base_->mutex_ is held.
        std::map<TrackKey, std::vector<HeldPublish>> held_publish_;

        struct PendingRequest
        {
            NodeIdValueType target{ 0 };
            std::chrono::steady_clock::time_point deadline;

            bool fetch{ false };
            Encoding encoding{ Encoding::kMoqt18 };
            bool answered{ false };
            bool ended{ false };
            bool reset{ false };
            /// Ingress session and stream id of the fetch stream, once it starts.
            std::optional<std::pair<PeerSessionId, std::uint64_t>> stream;
            /// Callbacks for this request running now. A timeout or a publisher's error is reported after they
            /// finish. Counted before any step that may erase the request.
            std::uint32_t delivering{ 0 };
            /// A publisher's error held until `delivering` reaches zero.
            std::optional<RequestError> error;

            /// The deadline covers the answer, the start of a fetch stream, and the wait after a reset.
            bool Expired(std::chrono::steady_clock::time_point now) const
            {
                return now >= deadline && (ended || !(answered && stream));
            }
        };

        /// Requests that this node sent. A fetch stays until it has both its answer and its stream end.
        /// Touched only while info_base_->mutex_ is held.
        std::map<std::uint64_t, PendingRequest> requests_;
        std::uint64_t next_request_id_{ 1 };

        /// A fetch stream that this node writes toward the requester, as the publisher or as a relay.
        /// Its stream opens with the first bytes or the end.
        struct FetchStream
        {
            uint8_t priority{ 0 };
            /// Session and stream id that a relay copies from. Unset at the publisher.
            std::optional<std::pair<PeerSessionId, std::uint64_t>> ingress;
            bool started{ false };
            bool ended{ false };
            PeerSessionId egress_id{ 0 };
            ForwardingBase::FibEntry entry{};
        };

        using FetchStreams = std::map<PeerRequest, FetchStream>;

        /// By requester and request id. Touched only while info_base_->mutex_ is held.
        FetchStreams fetch_streams_;

        using SessionStream = std::pair<std::shared_ptr<PeerSession>, std::shared_ptr<QuicStream>>;

        /// Caller holds info_base_->mutex_. Opens the stream or adds `bytes` to it, and returns the step to run
        /// once the lock is released. Null when the bytes cannot go out.
        std::function<void()> PushFetchStream(const PeerRequest& request,
                                              FetchStream& stream,
                                              uint8_t priority,
                                              std::shared_ptr<std::vector<uint8_t>> bytes);
        /// Drops the fetch, resets its stream and calls OnPeerFetchCancel at the publisher. False when it is gone.
        bool CancelFetchStream(const PeerRequest& request);
        /// Caller holds info_base_->mutex_. Ends the stream, after the open when one is pending, and returns
        /// the stream to finish or reset once the lock is released.
        SessionStream EndFetchStream(FetchStreams::iterator it, bool reset);
        /// Caller holds info_base_->mutex_. Drops the fetch and returns its stream for the caller to reset.
        SessionStream DropFetchStream(FetchStreams::iterator it);
        /// Caller holds info_base_->mutex_. Records that a requested fetch's stream ended.
        void EndRequestedStream(std::map<std::uint64_t, PendingRequest>::iterator it, bool reset);
        /// Ends a callback that `delivering` counted.
        void Delivered(std::uint64_t request_id);
        /// Caller holds info_base_->mutex_. The fetch has its answer and its stream end. After a reset it
        /// stays one more timeout, so a REQUEST_ERROR that follows on the control stream still arrives.
        void SettleFetch(std::map<std::uint64_t, PendingRequest>::iterator it);
        /// Caller holds info_base_->mutex_. Records a request to the publisher of `track` and returns its route.
        std::optional<RequestRoute> AddRequest(const FullName& track, bool fetch);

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

        std::shared_ptr<QuicEndpoint> server_endpoint_;
        std::thread check_thr_;
    };

} // namespace moq::fabric
