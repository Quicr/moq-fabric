// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <moq/fabric/types.h>

#include <memory>
#include <optional>
#include <vector>

namespace moq::fabric {

    /**
     * @brief Relay-to-relay fabric
     *
     * @details Owns QUIC sessions to other relays and the forwarding tables for names, subscribes, and
     *      objects. The application does not use a MoQ session. It calls the methods below to publish
     *      interest, and implements Delegate to learn what peers want.
     *
     *      Methods are safe to call from the application thread. Delegate methods run on peering threads.
     */
    class PeerManager
    {
      public:
        explicit PeerManager(const Config& config);
        ~PeerManager();

        PeerManager(const PeerManager&) = delete;
        PeerManager& operator=(const PeerManager&) = delete;

        /**
         * @brief Receive fabric events
         *
         * @details Pass nullptr before the delegate is destroyed. The library does not own the delegate.
         */
        void SetDelegate(Delegate* delegate);

        /**
         * @brief Advertise a track or namespace
         *
         * @param encoding  MoQT draft of this publish. A publisher has one encoding. A later announce
         *      of the same name from this node does not replace it.
         */
        void Announce(const TrackName& name, Announcement kind, Encoding encoding);

        /// Withdraw a track or namespace. The encoding already stored for that publish is sent.
        void Withdraw(const TrackName& name, Announcement kind);

        void Subscribe(const TrackName& name, const SubscribeParams& params);
        void UpdateSubscribe(const TrackName& name, const SubscribeParams& params);
        void Unsubscribe(ScopeId scope_id, std::uint64_t track_hash);
        /// Scope 0.
        void Unsubscribe(std::uint64_t track_hash);

        /**
         * @brief Full track-name hash used on the wire and by SendData, Unsubscribe, and HasSubscribers
         *
         * @details The hash does not include `name.scope_id`. A track is the pair of scope and hash.
         */
        static std::uint64_t HashTrack(const TrackName& name);

        /// Accepted peers and peers this node dialed, with the latest smoothed RTT.
        std::vector<PeerSnapshot> Peers();

        /// Numeric node id assigned to this relay. It does not change after startup.
        std::uint64_t LocalNodeId() const;

        /**
         * @brief Dial host:port, or remember it when that peer is already accepted
         *
         * @details An address that is already dialed is a duplicate. An accepted session from that
         *      host is left up. The address is kept so this node dials it if the inbound session closes.
         *      `metric` is the cost advertised for this node on that session when it is greater than
         *      the node metric.
         */
        PeerAdminResult AddPeer(const std::string& host,
                                std::uint16_t port,
                                std::optional<std::uint64_t> metric = std::nullopt);

        /// Disconnect host:port and drop its forwarding state. Missing peers fail.
        PeerAdminResult RemovePeer(const std::string& host, std::uint16_t port);

        /**
         * @brief Change the metric advertised on an existing peering session
         *
         * @details The session value is used for this node's advertisements on that session only when
         *      it is greater than the node metric. The new cost is advertised again when it changes.
         */
        PeerAdminResult SetPeerMetric(const std::string& host, std::uint16_t port, std::uint64_t metric);

        /**
         * @brief Drop a peer's connection and forwarding state
         *
         * @details A dialed peer is connected again. An accepted peer is only disconnected.
         */
        PeerAdminResult RestartPeer(const std::string& host, std::uint16_t port);

        /// True when at least one peer still wants objects for this track.
        bool HasSubscribers(ScopeId scope_id, std::uint64_t track_hash) const;
        /// Scope 0.
        bool HasSubscribers(std::uint64_t track_hash) const;

        /**
         * @brief Send one object to every peer subscribed to the track
         *
         * @param scope_id    Scope of the track
         * @param track_hash  Full track name hash. The same value passed to Subscribe callbacks.
         */
        void SendData(ScopeId scope_id,
                      std::uint64_t track_hash,
                      uint8_t priority,
                      uint32_t ttl_ms,
                      DataType type,
                      uint64_t group_id,
                      uint64_t subgroup_id,
                      std::shared_ptr<const std::vector<uint8_t>> data);

        /// Scope 0.
        void SendData(std::uint64_t track_hash,
                      uint8_t priority,
                      uint32_t ttl_ms,
                      DataType type,
                      uint64_t group_id,
                      uint64_t subgroup_id,
                      std::shared_ptr<const std::vector<uint8_t>> data);

        /**
         * @brief Finish a subgroup stream
         *
         * @param reset  True closes the stream with a reset. False finishes it after queued bytes.
         */
        void EndSubgroup(ScopeId scope_id,
                         std::uint64_t track_hash,
                         uint64_t group_id,
                         uint64_t subgroup_id,
                         bool reset = false);

        /// Scope 0.
        void EndSubgroup(std::uint64_t track_hash, uint64_t group_id, uint64_t subgroup_id, bool reset = false);

        /// Four integers would bind to the scope 0 form with every argument shifted. Pass the scope as ScopeId.
        void EndSubgroup(std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t) = delete;

        /**
         * @brief Ask the node that announced a track for its state
         *
         * @details The answer arrives as Delegate::OnPeerTrackStatusOk or Delegate::OnPeerRequestError
         *      with the returned id, possibly before this returns. Empty when the fabric does not know a
         *      reachable node that announced the track or a namespace covering it.
         */
        std::optional<std::uint64_t> RequestTrackStatus(const TrackName& name);

        /// Answer Delegate::OnPeerTrackStatus.
        void AnswerTrackStatus(const PeerRequest& request, const TrackStatusOk& ok);

        /// Fail a request from a peer. A fetch stream that is already open is reset.
        void RejectRequest(const PeerRequest& request, const RequestError& error);

        /**
         * @brief Ask the node that announced a track for a range of its objects
         *
         * @details The answer arrives as Delegate::OnPeerFetchOk, and the objects as OnPeerFetchData
         *      followed by OnPeerFetchEnd. A failure arrives as OnPeerRequestError. Empty when the fabric
         *      does not know a reachable node that announced the track or a namespace covering it.
         */
        std::optional<std::uint64_t> Fetch(const TrackName& name, const FetchParams& params);

        /**
         * @brief Stop a fetch that this node sent
         *
         * @details A callback for `request_id` that a peering thread has already started can still arrive
         *      after this returns.
         */
        void CancelFetch(std::uint64_t request_id);

        /// Send FETCH_OK for Delegate::OnPeerFetch. It can come before, between, or after the data.
        void AcceptFetch(const PeerRequest& request, const FetchOk& ok);

        /// Append bytes to the fetch stream. False once the fetch is cancelled or ended, or its requester is gone.
        bool SendFetchData(const PeerRequest& request, std::shared_ptr<const std::vector<uint8_t>> data);

        /// Finish the fetch stream, or reset it when `reset` is true.
        void EndFetch(const PeerRequest& request, bool reset = false);

      private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
    };

} // namespace moq::fabric
