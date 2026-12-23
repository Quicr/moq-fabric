// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#include "engine.h"
#include "name.h"
#include "version.h"

#include "fabric/messages/data_header.h"

#include <spdlog/sinks/stdout_color_sinks.h>

// Host matching resolves names with getaddrinfo. On Windows those declarations
// come from Winsock, which picoquic.h already includes. The POSIX headers are
// not present there.
#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <set>

#define LOGGER config_.logger

namespace moq::fabric {
    namespace {
        void ApplySubscribeAttributes(SubscribeInfo& info, const SubscribeParams& params)
        {
            info.details.priority = params.priority;
            info.details.delivery_timeout = params.delivery_timeout_ms;
            info.details.expires = params.expires_ms;
            info.details.forward = params.forward;
            info.details.new_group_request_id = params.new_group_request_id;
        }

        SubscribeParams ToParams(const SubscribeInfo& info)
        {
            SubscribeParams params;
            params.priority = info.details.priority;
            params.delivery_timeout_ms = info.details.delivery_timeout;
            params.expires_ms = info.details.expires;
            params.forward = static_cast<uint8_t>(info.details.forward);
            params.new_group_request_id = info.details.new_group_request_id;
            return params;
        }

        std::filesystem::path SubscribeSequencePath(const Config& config)
        {
            std::string safe;
            safe.reserve(config.node_id.size());
            for (unsigned char c : config.node_id) {
                if (std::isalnum(c) || c == '-' || c == '_') {
                    safe.push_back(static_cast<char>(c));
                } else {
                    safe.push_back('_');
                }
            }
            if (safe.empty()) {
                safe = "node";
            }

            const auto file = "subscribe-seq-" + safe;
            if (!config.tls_cert_filename.empty()) {
                const auto parent = std::filesystem::path(config.tls_cert_filename).parent_path();
                if (!parent.empty()) {
                    return parent / file;
                }
            }
            return std::filesystem::temp_directory_path() / file;
        }

        TrackName ToTrackName(const TrackIdentity& track)
        {
            TrackName out;
            out.name = track.name;
            out.scope_id = track.scope_id;
            for (const auto& entry : track.name_space.GetEntries()) {
                out.name_space.emplace_back(entry.begin(), entry.end());
            }
            return out;
        }

        NameSpace ToNamespace(const std::vector<std::vector<uint8_t>>& entries)
        {
            if (entries.empty()) {
                return {};
            }
            return NameSpace(entries);
        }

        FullName ToFullName(const TrackName& name)
        {
            return { ToNamespace(name.name_space), name.name, name.scope_id };
        }

        ForwardingBase::StreamKey SubgroupStreamKey(uint64_t group_id, uint64_t subgroup_id)
        {
            return { .a = group_id, .b = subgroup_id };
        }

        ForwardingBase::StreamKey IngressStreamKey(uint64_t stream_id)
        {
            return { .a = stream_id, .b = 0 };
        }

        void AdvanceSeqIfUnchanged(SubscribeInfo& info, uint16_t seq_before)
        {
            if (info.details.seq != seq_before) {
                return;
            }

            info.details.seq =
              info.details.seq < 0xFFFF ? static_cast<uint16_t>(info.details.seq + 1) : static_cast<uint16_t>(0);
        }

        // One stored announce can carry both kinds. An empty track name hashes the same as its
        // namespace, and the record keeps the flags of whichever arrived first. A peer that connects
        // later has to be sent each kind. The track goes first so a peer that keeps only the first
        // message still has somewhere to deliver objects.
        std::vector<AnnounceInfo> AnnounceMessages(const AnnounceInfo& stored)
        {
            uint8_t kinds = stored.details.kinds;
            if (kinds == 0) {
                kinds = (stored.details.flags & 1) != 0 ? static_cast<uint8_t>(0x1) : static_cast<uint8_t>(0x2);
            }

            std::vector<AnnounceInfo> messages;
            messages.reserve(2);
            if ((kinds & 0x2) != 0) {
                auto track = stored;
                track.details.flags = static_cast<uint8_t>(track.details.flags & static_cast<uint8_t>(~1));
                messages.push_back(std::move(track));
            }
            if ((kinds & 0x1) != 0) {
                auto name_space = stored;
                name_space.details.flags = static_cast<uint8_t>(name_space.details.flags | 1);
                messages.push_back(std::move(name_space));
            }
            return messages;
        }
    }

    // ------------------------------------------------------------
    // Methods used by peer session to feedback info and actions
    // ------------------------------------------------------------

    void Engine::NodeReceived(PeerSessionId peer_session_id, const NodeInfo& node_info, bool withdraw)
    try {
        SPDLOG_LOGGER_INFO(LOGGER,
                           "Node peer_session_id: {} received id: {} contact: {} should delete = {}",
                           peer_session_id,
                           NodeId().Value(node_info.id),
                           node_info.contact,
                           withdraw);

        auto peer_session = GetPeerSession(peer_session_id);

        if (not withdraw) {
            const auto added = info_base_->AddNode(peer_session, node_info);
            if (added.best_changed || added.best_info_changed) {
                // Append this node, not the advertised one. The path records who forwarded the
                // advertisement so the next hop can prefer a lower metric and stop loops.
                // PropagateNodeInfo replaces the hop metric with each egress session's metric.
                auto adv_node_info = node_info;
                adv_node_info.path.push_back(peer_session->ForwardPathItem());
                PropagateNodeInfo(adv_node_info);
            }
            if (added.best_changed) {
                MoveSubscriberToBest(node_info.id);
            }
        } else {
            // Forward the withdraw only when this was the last path. Another session may still
            // reach the node, and repeating the withdraw would erase that route.
            const bool still_reachable = info_base_->RemoveNode(peer_session_id, node_info.id);
            if (!still_reachable) {
                auto adv_node_info = node_info;
                adv_node_info.path.push_back(peer_session->ForwardPathItem());
                PropagateNodeInfo(adv_node_info, true);
                ForwardWithdrawnSource(peer_session_id, node_info.id);
            }
        }
    } catch (const std::exception&) {
        SPDLOG_LOGGER_DEBUG(LOGGER,
                            "Cannot find peer session {} to process node info received id: {} contact: {}",
                            peer_session_id,
                            NodeId().Value(node_info.id),
                            node_info.contact);
    }

    bool Engine::HasSubscribers(TrackKey track) const
    {
        std::lock_guard lock(info_base_->mutex_);
        for (auto it = info_base_->client_fib_.lower_bound({ track, 0 }); it != info_base_->client_fib_.end(); ++it) {
            auto& [key, fib] = *it;

            if (key.first != track)
                break;

            return true;
        }

        return false;
    }

    void Engine::SubscribeInfoReceived(PeerSessionId peer_session_id,
                                        SubscribeInfo& subscribe_info,
                                        bool withdraw,
                                        bool ignore_sequence)
    try {
        SPDLOG_LOGGER_INFO(
          LOGGER,
          "Subscribe info received peer_session_id: {} fullname: {} namespace: {} source_node: {} withdraw: {}",
          peer_session_id,
          subscribe_info.details.track_hash.track_fullname_hash,
          subscribe_info.details.track_hash.track_namespace_hash,
          NodeId().Value(subscribe_info.track.source_node_id),
          withdraw);

        std::unique_lock ib_lock(info_base_->mutex_);

        std::shared_ptr<PeerSession> peer_session;
        if (auto server_it = server_peer_sessions_.find(peer_session_id); server_it != server_peer_sessions_.end()) {
            peer_session = server_it->second;
        } else if (auto client_it = client_peer_sessions_.find(peer_session_id);
                   client_it != client_peer_sessions_.end()) {
            peer_session = client_it->second;
        }
        // A relay learns its own subscribe again when two sessions exist toward the next hop.
        // Installing that echo as a forwarding entry makes HasSubscribers stay true after the
        // local client leaves, so the upstream subscribe is never withdrawn and the publisher
        // keeps sending to a peer.
        if (subscribe_info.track.source_node_id == node_info_.id) {
            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Ignoring echoed subscribe fullname: {} withdraw: {}",
                                subscribe_info.details.track_hash.track_fullname_hash,
                                withdraw);
            return;
        }

        // A live session is required to accept a new advertisement. Retiring a source that has
        // already left the node table still drops the entry when the session is already gone.
        if (!peer_session && !ignore_sequence) {
            return;
        }

        const auto is_updated = withdraw ? info_base_->RemoveSubscribe(subscribe_info, ignore_sequence)
                                         : info_base_->AddSubscribe(subscribe_info);
        // A restarted session replays the current sequence while the old session is still up.
        // The sequence is not newer, and dropping it leaves the publisher subscribed to a session
        // that is about to go away. An older sequence is still ignored.
        const bool live_replay = !is_updated && !withdraw && info_base_->IsLiveSubscribe(subscribe_info);

        if (!is_updated && !live_replay) {
            // Equal or older than the stored sequence. A delayed update must not change forwarding.
            return;
        }

        if (is_updated) {
            for (const auto& sess : client_peer_sessions_) {
                if (peer_session_id != sess.first)
                    sess.second->SendSubscribeInfo(subscribe_info, withdraw);
            }

            for (const auto& sess : server_peer_sessions_) {
                if (peer_session_id != sess.first)
                    sess.second->SendSubscribeInfo(subscribe_info, withdraw);
            }
        } else {
            RelayLiveSubscribe(peer_session_id, subscribe_info);
        }

        /*
         * On subscribe, check if there are client announcements that match it. If so,
         * find best peer session and update peer session with subscribe node id
         * and send notification to client manager that there is a subscribe.
         */
        if (not withdraw) {
            uint64_t update_ref = rand();
            bool path_ready{ false };

            const auto priority = subscribe_info.details.priority;
            auto bp_it = info_base_->nodes_best_.find(subscribe_info.track.source_node_id);
            if (bp_it == info_base_->nodes_best_.end()) {
                SPDLOG_LOGGER_INFO(LOGGER,
                                   "No route yet to subscriber source_node: {} for fullname: {}",
                                   NodeId().Value(subscribe_info.track.source_node_id),
                                   subscribe_info.details.track_hash.track_fullname_hash);
            } else {
                const auto best_session = bp_it->second.lock();
                if (best_session) {
                    SPDLOG_LOGGER_DEBUG(
                      LOGGER,
                      "Best peer session for subscribe fullname: {} source_node: {} is via peer_session_id: {}",
                      subscribe_info.details.track_hash.track_fullname_hash,
                      subscribe_info.track.source_node_id,
                      best_session->GetSessionId());

                    if (auto [sns_id, is_new] = best_session->AddSubscribeSourceNode(
                          subscribe_info.track.Key(), subscribe_info.track.source_node_id, priority);
                        is_new) {
                        path_ready = true;
                        SPDLOG_LOGGER_INFO(
                          LOGGER,
                          "New source added to peer session for subscribe fullname: {} source_node: {} is "
                          "via peer_session_id: {} sns_id: {}",
                          subscribe_info.details.track_hash.track_fullname_hash,
                          subscribe_info.track.source_node_id,
                          best_session->GetSessionId(),
                          sns_id);

                        // Key is the egress session. SendData uses that session, and withdraw removes it.
                        info_base_->client_fib_.try_emplace(
                          { subscribe_info.track.Key(), best_session->GetSessionId() },
                          ForwardingBase::FibEntry{ update_ref, {}, sns_id, bp_it->second });
                    }
                }
            }

            // A restored session sends the same subscribe again. The record is not new, but the
            // forwarding path is, and the publisher has to start sending onto it.
            if (is_updated || path_ready || live_replay) {
                SPDLOG_LOGGER_DEBUG(LOGGER,
                                    "Notifying delegate of subscribe fullname: {} new_group_request: {}",
                                    subscribe_info.details.track_hash.track_fullname_hash,
                                    subscribe_info.details.new_group_request_id.has_value()
                                      ? static_cast<std::int64_t>(*subscribe_info.details.new_group_request_id)
                                      : std::int64_t{ -1 });
                subscribe_events_.push_back(
                  [name = ToTrackName(subscribe_info.track),
                   track_hash = subscribe_info.details.track_hash.track_fullname_hash,
                   params = ToParams(subscribe_info)](Delegate& delegate) {
                      delegate.OnPeerSubscribe(name, track_hash, params);
                  });
            }
        } else {
            const auto track = subscribe_info.track.Key();
            const auto source_id = subscribe_info.track.source_node_id;

            // The SNS may sit on a session that is no longer nodes_best_. Drop the source everywhere
            // so the next hop withdraws its peer forwarding entry and stops sending.
            auto drop_source = [&](const std::shared_ptr<PeerSession>& session) {
                if (!session) {
                    return;
                }

                const auto [node_removed, sns_removed] = session->RemoveSubscribeSourceNode(track, source_id);
                if (!node_removed && !sns_removed) {
                    return;
                }

                if (!sns_removed) {
                    return;
                }

                SPDLOG_LOGGER_INFO(LOGGER,
                                   "No subscribe nodes left via peer session {}, removed subscribe fullname: {}",
                                   session->GetSessionId(),
                                   track.fullname_hash);

                for (auto fib_it = info_base_->client_fib_.lower_bound({ track, 0 });
                     fib_it != info_base_->client_fib_.end();) {
                    if (fib_it->first.first != track) {
                        break;
                    }

                    const auto egress = fib_it->second.peer_session.lock();
                    const bool same_session = fib_it->first.second == session->GetSessionId() ||
                                              (egress && egress->GetSessionId() == session->GetSessionId());
                    if (!same_session) {
                        ++fib_it;
                        continue;
                    }

                    CloseFibStreams(fib_it->second);
                    fib_it = info_base_->client_fib_.erase(fib_it);
                }
            };

            for (const auto& [_, session] : client_peer_sessions_) {
                drop_source(session);
            }
            for (const auto& [_, session] : server_peer_sessions_) {
                drop_source(session);
            }

            bool remote_subscribers{ false };
            if (const auto sub_it = info_base_->subscribes_.find(track); sub_it != info_base_->subscribes_.end()) {
                for (const auto& [id, _] : sub_it->second) {
                    if (id != node_info_.id) {
                        remote_subscribers = true;
                        break;
                    }
                }
            }

            if (!remote_subscribers) {
                held_publish_.erase(track);
                for (auto fib_it = info_base_->client_fib_.lower_bound({ track, 0 });
                     fib_it != info_base_->client_fib_.end();) {
                    if (fib_it->first.first != track) {
                        break;
                    }
                    CloseFibStreams(fib_it->second);
                    fib_it = info_base_->client_fib_.erase(fib_it);
                }

                SPDLOG_LOGGER_INFO(LOGGER, "No peers left for subscribe fullname: {}", track.fullname_hash);
            }

            // A leftover fib is not a subscriber. The publisher stops when no remote node
            // still wants the track.
            subscribe_events_.push_back([track, remote_subscribers](Delegate& delegate) {
                delegate.OnPeerUnsubscribe(track.scope_id, track.fullname_hash, remote_subscribers);
            });
        }

        ReportSubscribeEvents(ib_lock);
    } catch (const std::exception& e) {
        SPDLOG_LOGGER_ERROR(LOGGER, "Caught exception during subscribe info received: {}", e.what());
        // ignore
    }

    void Engine::ReportSubscribeEvents(std::unique_lock<std::recursive_mutex>& ib_lock)
    {
        if (reporting_subscribes_) {
            return;
        }
        reporting_subscribes_ = true;
        while (!subscribe_events_.empty()) {
            const auto event = std::move(subscribe_events_.front());
            subscribe_events_.pop_front();

            ib_lock.unlock();
            try {
                if (auto* delegate = LoadDelegate()) {
                    event(*delegate);
                }
            } catch (const std::exception& e) {
                SPDLOG_LOGGER_ERROR(LOGGER, "Caught exception in a subscribe callback: {}", e.what());
            }
            ib_lock.lock();
        }
        reporting_subscribes_ = false;
    }

    void Engine::AnnounceInfoReceived(PeerSessionId peer_session_id,
                                      const AnnounceInfo& announce_info,
                                      bool withdraw,
                                      bool source_gone)
    try {
        auto th = TrackHash(announce_info.track.name_space, announce_info.track.name);
        SPDLOG_LOGGER_INFO(LOGGER,
                           "Announce info received peer_session_id: {} namespace hash: {} name hash: {} fullname hash: "
                           "{} == {} withdraw: {} flags: {} encoding: {}",
                           peer_session_id,
                           th.track_namespace_hash,
                           th.track_name_hash,
                           th.track_fullname_hash,
                           announce_info.track.fullname_hash,
                           withdraw,
                           static_cast<int>(announce_info.details.flags),
                           static_cast<int>(announce_info.details.encoding));

        // This node published the announce. A peer echoing it, or withdrawing it, must not
        // erase that publish or flood the withdraw back out.
        if (announce_info.track.source_node_id == node_info_.id) {
            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Ignoring echoed announce fullname: {} withdraw: {}",
                                announce_info.track.fullname_hash,
                                withdraw);
            return;
        }

        // A message from a session that is already gone is dropped. GetPeerSession throws.
        (void)GetPeerSession(peer_session_id);
        const bool updated = !withdraw ? info_base_->AddAnnounce(announce_info, peer_session_id)
                                       : (source_gone ? info_base_->RemoveAnnounce(announce_info)
                                                      : info_base_->RemoveAnnounce(announce_info, peer_session_id));
        if (!updated && !withdraw) {
            // A publisher has one encoding. The first announce keeps it. The session is
            // recorded either way, so a later withdraw from this path is not the last copy.
            std::lock_guard lock(info_base_->mutex_);
            const auto stored = info_base_->announces_.find(announce_info.track.Key());
            if (stored != info_base_->announces_.end()) {
                const auto source = stored->second.find(announce_info.track.source_node_id);
                if (source != stored->second.end() &&
                    source->second.details.encoding != announce_info.details.encoding) {
                    SPDLOG_LOGGER_WARN(LOGGER,
                                       "Ignoring announce encoding {} for fullname: {}; publisher already uses {}",
                                       static_cast<int>(announce_info.details.encoding),
                                       announce_info.track.fullname_hash,
                                       static_cast<int>(source->second.details.encoding));
                }
            }
            // Don't send to other peers if we have seen this before (loop)
            return;
        }

        if (withdraw && !updated) {
            // Another session still carries it, or this session had no copy. Don't flood.
            return;
        }

        for (const auto& sess : client_peer_sessions_) {
            if (peer_session_id != sess.first)
                sess.second->SendAnnounceInfo(announce_info, withdraw);
        }

        for (const auto& sess : server_peer_sessions_) {
            if (peer_session_id != sess.first)
                sess.second->SendAnnounceInfo(announce_info, withdraw);
        }

        // A session drop withdraws announces whose source node is already gone. The client
        // manager keeps that publish: the same node advertises it again when the peer returns.
        // An explicit withdraw is delivered only once no other session still carries it.
        // One path losing the origin must not unpublish a track another session still advertises.
        bool source_reachable = announce_info.track.source_node_id == node_info_.id;
        if (!source_reachable) {
            std::lock_guard lock(info_base_->mutex_);
            source_reachable = info_base_->nodes_best_.contains(announce_info.track.source_node_id);
        }

        if (withdraw && !source_reachable) {
            return;
        }

        if (auto* delegate = LoadDelegate()) {
            const auto name = ToTrackName(announce_info.track);
            if (announce_info.details.flags & 1) {
                delegate->OnPeerNamespace(name.scope_id, name.name_space, announce_info.details.encoding, withdraw);
            } else {
                delegate->OnPeerTrack(name, announce_info.details.encoding, withdraw);
            }
        }

    } catch (const std::exception&) {
        // ignore
    }

    void Engine::SessionChanged(PeerSessionId peer_session_id,
                                PeerSession::StatusValue status,
                                [[maybe_unused]] const NodeInfo& remote_node_info)
    {
        switch (status) {
            case PeerSession::StatusValue::kConnected: {
                SPDLOG_LOGGER_INFO(LOGGER, "Peer session connected peer_session_id: {}", peer_session_id);
                if (auto* delegate = LoadDelegate()) {
                    delegate->OnPeerUp(peer_session_id);
                }
                break;
            }
            case PeerSession::StatusValue::kConnecting:
                break;

            default: {
                SPDLOG_LOGGER_INFO(LOGGER, "Peer session not connected peer_session_id: {}", peer_session_id);
                if (auto* delegate = LoadDelegate()) {
                    delegate->OnPeerDown(peer_session_id);
                }

                // Identify the session by pointer. A dialer drops its QUIC connection before this
                // runs, so GetSessionId() is already 0 and cannot be matched against the tables.
                std::shared_ptr<PeerSession> dying;
                {
                    std::lock_guard lock(mutex_);
                    if (const auto it = server_peer_sessions_.find(peer_session_id);
                        it != server_peer_sessions_.end()) {
                        dying = it->second;
                    } else if (const auto it = client_peer_sessions_.find(peer_session_id);
                               it != client_peer_sessions_.end()) {
                        dying = it->second;
                    }
                }

                // Nodes whose next hop was this session. Captured before purge selects the
                // remaining path. A subscriber still reached through another session keeps the
                // subscribe; the next subgroup uses that session.
                std::set<NodeIdValueType> was_best;
                if (dying) {
                    std::lock_guard lock(info_base_->mutex_);
                    for (const auto& [node_id, weak] : info_base_->nodes_best_) {
                        if (const auto session = weak.lock(); session && session == dying) {
                            was_best.insert(node_id);
                        }
                    }
                }

                ForwardingBase::SessionPurge purged;
                if (!stop_)
                    purged = info_base_->PurgePeerSessionInfo(peer_session_id);
                ClosePurgedStreams(purged);
                CloseSessionChannels(peer_session_id, dying, purged);
                const auto& gone = purged.gone;

                std::vector<SubscribeInfo> remove_sub;
                {
                    std::lock_guard lock(info_base_->mutex_);
                    for (const auto& [_, by_source] : info_base_->subscribes_) {
                        for (const auto& [source_id, si] : by_source) {
                            if (std::find(gone.begin(), gone.end(), source_id) != gone.end()) {
                                remove_sub.emplace_back(si);
                            }
                        }
                    }
                }

                for (auto& si : remove_sub) {
                    SubscribeInfoReceived(peer_session_id, si, true, true);
                }

                // purged.nodes is every node this session was the last path to, including the
                // peer that just disconnected. A replacement session keeps the node out of this
                // list, so the withdraw is not sent over a route that is already back.
                for (const auto& node : purged.nodes) {
                    PropagateNodeInfo(node, true);
                }

                if (!gone.empty()) {
                    std::vector<AnnounceInfo> drop_announces;
                    {
                        std::lock_guard lock(info_base_->mutex_);
                        for (const auto& [_, by_source] : info_base_->announces_) {
                            for (const auto& [source_id, info] : by_source) {
                                if (std::find(gone.begin(), gone.end(), source_id) != gone.end()) {
                                    drop_announces.push_back(info);
                                }
                            }
                        }
                    }
                    // The source node is gone, so every session's copy is withdrawn. A withdraw
                    // from one live session does not do this while another session still has it.
                    for (auto& info : drop_announces) {
                        for (const auto& message : AnnounceMessages(info)) {
                            AnnounceInfoReceived(peer_session_id, message, true, true);
                        }
                    }
                }

                // This session is no longer a carrier. A kind another session still advertises
                // stays. A kind nobody else carries stays stored until an explicit withdraw.
                if (peer_session_id != 0) {
                    info_base_->DetachAnnounceSession(peer_session_id);
                }

                // Refresh after the withdraws. A subscribe sent first is dropped when the next
                // hop applies the withdraw, and the subgroup then has no egress.
                for (const auto node_id : was_best) {
                    if (node_id == node_info_.id || node_id == 0) {
                        continue;
                    }
                    if (std::find(gone.begin(), gone.end(), node_id) != gone.end()) {
                        continue;
                    }
                    MoveSubscriberToBest(node_id);
                }

                // Remove all announces if no active peering sessions exists. This runs on the
                // packet thread, which also inserts and erases those maps under mutex_.
                bool remove_announce{ true };
                {
                    std::lock_guard lock(mutex_);
                    for (const auto& [id, peer_sess] : client_peer_sessions_) {
                        if (peer_sess->Status() == PeerSession::StatusValue::kConnected) {
                            remove_announce = false;
                            break;
                        }
                    }

                    if (remove_announce) {
                        for (const auto& [id, peer_sess] : server_peer_sessions_) {
                            if (peer_sess->Status() == PeerSession::StatusValue::kConnected) {
                                remove_announce = false;
                                break;
                            }
                        }
                    }
                }

                if (remove_announce) {
                    // Announcements learned from peers are already withdrawn with those nodes.
                    // This node's own announcements stay, so the next session advertises them
                    // and the client manager starts the publish again.
                    info_base_->DropLearnedAnnounces(node_info_.id);
                }

                break;
            }
        }
    }

    void Engine::ForwardPeerData(PeerSessionId peer_session_id,
                                 bool is_new_stream,
                                 uint64_t stream_id,
                                 DataHeader data_header,
                                 std::shared_ptr<const std::vector<uint8_t>> data,
                                 uint64_t data_offset,
                                 SendFlags eflags,
                                 int open_attempts,
                                 bool egress_retry)
    {
        // Opening a QUIC stream waits on that connection's packet thread. The forwarding lock cannot
        // be held across that wait: the other thread takes the same lock from its own callback.
        struct Step
        {
            bool to_delegate{ false };
            TrackKey track;
            std::shared_ptr<const std::vector<uint8_t>> client_data;

            std::shared_ptr<PeerSession> session;
            PeerSessionId egress_id{ 0 };
            std::shared_ptr<QuicStream> stream;
            bool open_stream{ false };
            bool close_after_send{ false };
            bool reset_after_send{ false };
            ForwardingBase::StreamKey key{};
            std::shared_ptr<std::vector<uint8_t>> data;
            std::vector<std::shared_ptr<std::vector<uint8_t>>> pending;
        };

        const bool channel = IsChannelType(data_header.type);
        if (channel && !eflags.reliable) {
            // Node channels are streams only.
            return;
        }

        std::vector<Step> steps;
        bool stash = false;

        {
            std::lock_guard lock(info_base_->mutex_);
            auto it = info_base_->peer_fib_.find({ peer_session_id, data_header.sns_id });
            if (it == info_base_->peer_fib_.end()) {
                stash = true;
            } else {
                bool accepted = false;
                // TODO(tievens): Replace data_out with new transport multiple data
                for (auto& [out_peer_sess_id, entry] : it->second) {
                    if (out_peer_sess_id == peer_session_id)
                        continue; // Skip; don't send back to same peer or if it's self

                    if (entry.drain && (is_new_stream || eflags.reliable == false)) {
                        // This peer is only finishing streams it already accepted.
                        // A later refresh of the same egress replays what we stash below.
                        continue;
                    }

                    if (out_peer_sess_id == 0) { // self; Client manager is interested
                        if (egress_retry) {
                            // Delivered on the first pass. Another first object would give the
                            // delegate a second stream id that is never closed.
                            accepted = true;
                            continue;
                        }

                        Step step;
                        step.to_delegate = true;
                        if (!channel) {
                            // TODO(tievens): Consider maintaining a client specific si map to avoid second map lookup
                            const auto sub_it = info_base_->subscribes_.find(data_header.Track());
                            if (sub_it == info_base_->subscribes_.end()) {
                                continue;
                            }

                            const auto& si_it = sub_it->second.find(node_info_.id);
                            if (si_it == sub_it->second.end()) {
                                continue;
                            }
                            step.track = si_it->second.track.Key();
                        }
                        step.client_data = data;
                        if (data_offset != 0) {
                            step.client_data =
                              std::make_shared<std::vector<uint8_t>>(data->begin() + data_offset, data->end());
                        }
                        steps.push_back(std::move(step));
                        accepted = true;
                        continue;
                    }

                    if (egress_retry && eflags.reliable) {
                        const auto key = IngressStreamKey(stream_id);
                        if (entry.streams.contains(key) || entry.opening.contains(key)) {
                            // This egress already has the stream or is opening it.
                            accepted = true;
                            continue;
                        }
                    }

                    auto out_peer_sess = entry.peer_session.lock();
                    if (out_peer_sess == nullptr) {
                        continue;
                    }

                    Step step;
                    step.session = std::move(out_peer_sess);
                    step.egress_id = out_peer_sess_id;
                    step.data = std::make_shared<std::vector<uint8_t>>(data->begin(), data->end());

                    // Update SNS_ID if new stream header included or if datagram (both have sns_id)
                    if (is_new_stream || eflags.reliable == false) {
                        auto sns_id_bytes = BytesOf(entry.out_sns_id);
                        std::copy(sns_id_bytes.rbegin(), sns_id_bytes.rend(), step.data->begin() + 2);
                    }

                    if (eflags.reliable) {
                        step.key = IngressStreamKey(stream_id);
                        auto sid_it = entry.streams.find(step.key);
                        if (sid_it == entry.streams.end()) {
                            if (!is_new_stream) {
                                // The egress stream is still being opened on the other connection.
                                // Dropping these bytes leaves the next hop with a header and no object.
                                if (entry.QueueDuringOpen(step.key, step.data)) {
                                    accepted = true;
                                }
                                continue;
                            }
                            step.open_stream = true;
                            // Record the open before releasing the lock. CloseStream can run before
                            // the connection thread inserts the stream.
                            entry.ArmOpen(step.key);
                        } else {
                            step.stream = sid_it->second;
                        }
                    }

                    steps.push_back(std::move(step));
                    accepted = true;
                }

                // No egress can take this object yet. Hold it until a subscribe refresh
                // marks one current again. Counting a drained or gone session as delivered
                // drops the subgroup.
                if (!accepted && (is_new_stream || eflags.reliable == false)) {
                    stash = true;
                }
            }
        }

        if (stash) {
            if (auto peer_sess = FindPeerSession(peer_session_id)) {
                peer_sess->StashPending(PeerSession::PendingData{
                  is_new_stream, stream_id, data_header, std::move(data), data_offset, eflags, egress_retry });
            }
            return;
        }

        for (auto& step : steps) {
            if (step.to_delegate) {
                auto* delegate = LoadDelegate();
                if (delegate == nullptr) {
                    continue;
                }
                if (channel) {
                    const auto source = data_header.source_node_id;
                    if (!is_new_stream) {
                        if (const auto local_id = info_base_->LocalStreamId(peer_session_id, stream_id)) {
                            delegate->OnPeerChannelData(source, *local_id, data_header.type, false, step.client_data);
                        }
                        continue;
                    }

                    // Same order as a track stream: deliver, then record, so a purge cannot close it first.
                    const auto local_id = info_base_->NextLocalStreamId();
                    info_base_->BeginChannelDelivery(local_id);
                    delegate->OnPeerChannelData(source, local_id, data_header.type, true, step.client_data);
                    ForwardingBase::DeliveredStream delivered;
                    delivered.local_stream_id = local_id;
                    delivered.channel = true;
                    delivered.source_node_id = source;
                    switch (info_base_->NoteLocalChannel(peer_session_id, stream_id, delivered)) {
                        case ForwardingBase::ChannelNote::kRecorded:
                            break;
                        case ForwardingBase::ChannelNote::kSessionGone:
                            delegate->OnPeerChannelClosed(source, local_id, true);
                            break;
                        case ForwardingBase::ChannelNote::kClosed:
                            if (const auto ingress = FindPeerSession(peer_session_id)) {
                                auto ingress_stream = std::make_shared<QuicStream>();
                                ingress_stream->id = stream_id;
                                ingress->CloseStream(ingress_stream, StreamClose::kStopSending);
                            }
                            break;
                    }
                    continue;
                }
                if (!eflags.reliable) {
                    delegate->OnPeerData(
                      step.track.scope_id, step.track.fullname_hash, false, std::nullopt, step.client_data);
                    continue;
                }
                if (!is_new_stream) {
                    // An unrecorded stream was already closed to the delegate.
                    if (const auto local_stream_id = info_base_->LocalStreamId(peer_session_id, stream_id)) {
                        delegate->OnPeerData(
                          step.track.scope_id, step.track.fullname_hash, false, local_stream_id, step.client_data);
                    }
                    continue;
                }

                // The first object is delivered before the stream is recorded, so a purge cannot
                // report the close ahead of it. A session that disappears in that gap has already
                // lost its forwarding entry, so close here.
                const auto local_stream_id = info_base_->NextLocalStreamId();
                delegate->OnPeerData(
                  step.track.scope_id, step.track.fullname_hash, true, local_stream_id, step.client_data);
                if (!info_base_->NoteLocalStream(peer_session_id, stream_id, step.track, local_stream_id)) {
                    delegate->OnPeerStreamClosed(step.track.scope_id, step.track.fullname_hash, local_stream_id, true);
                }
                continue;
            }

            auto session = step.session;
            if (!session) {
                continue;
            }
            // Opening the egress stream has to run on that connection's packet thread. Doing it
            // from the ingress thread and waiting deadlocks when the egress thread is forwarding
            // the other direction back here.
            session->OnConnectionThread([this,
                                         peer_session_id,
                                         data_header,
                                         eflags,
                                         data,
                                         data_offset,
                                         is_new_stream,
                                         stream_id,
                                         open_attempts,
                                         channel,
                                         step = std::move(step)]() mutable {
                if (step.open_stream) {
                    auto opened = step.session->CreateStream(data_header.priority);
                    std::shared_ptr<QuicStream> discard;
                    {
                        std::lock_guard lock(info_base_->mutex_);
                        const auto fib = info_base_->peer_fib_.find({ peer_session_id, data_header.sns_id });
                        const bool created = opened != nullptr;
                        if (fib == info_base_->peer_fib_.end() || !created) {
                            discard = std::move(opened);
                            if (fib != info_base_->peer_fib_.end()) {
                                if (const auto entry = fib->second.find(step.egress_id); entry != fib->second.end()) {
                                    bool ignored = false;
                                    entry->second.ConsumeOpen(step.key, ignored);
                                }
                                ReleaseDrainedPeerEgress(peer_session_id, data_header.sns_id, step.egress_id);
                            }
                        } else if (const auto entry = fib->second.find(step.egress_id); entry == fib->second.end()) {
                            discard = std::move(opened);
                        } else {
                            const auto [inserted_it, inserted] = entry->second.streams.try_emplace(step.key, opened);
                            if (!inserted) {
                                discard = std::move(opened);
                                step.stream = inserted_it->second;
                            } else {
                                step.close_after_send =
                                  entry->second.ConsumeOpen(step.key, step.reset_after_send, &step.pending);
                                step.stream = inserted_it->second;
                                if (step.close_after_send) {
                                    entry->second.streams.erase(inserted_it);
                                } else if (channel) {
                                    info_base_->channel_hops_[{ step.egress_id, step.stream->id }] =
                                      ForwardingBase::ChannelHop{ peer_session_id,
                                                                  data_header.sns_id,
                                                                  stream_id,
                                                                  step.egress_id,
                                                                  step.stream->id };
                                }
                            }
                        }
                    }
                    if (discard) {
                        step.session->CloseStream(discard, StreamClose::kReset);
                    }
                    if (step.stream == nullptr) {
                        // The connection went away while this open was waiting on its thread.
                        // Keep the original object so the next subscribe refresh sends it.
                        // A live egress retries on a later turn; this callback is already on the
                        // packet thread, so posting (not invoking) avoids running the retry inline.
                        if (auto ingress = FindPeerSession(peer_session_id)) {
                            ingress->StashPending(PeerSession::PendingData{
                              is_new_stream, stream_id, data_header, data, data_offset, eflags, true });
                            if (open_attempts < 2) {
                                const auto sns_id = data_header.sns_id;
                                const auto next = open_attempts + 1;
                                step.session->Defer([this, peer_session_id, sns_id, next] {
                                    const auto ingress_again = FindPeerSession(peer_session_id);
                                    if (!ingress_again) {
                                        return;
                                    }
                                    auto pending = ingress_again->TakePending(sns_id);
                                    for (auto& item : pending) {
                                        ForwardPeerData(peer_session_id,
                                                        item.is_new_stream,
                                                        item.stream_id,
                                                        item.header,
                                                        item.data,
                                                        item.data_offset,
                                                        item.flags,
                                                        next,
                                                        item.egress_retry);
                                    }
                                });
                            }
                        }
                        return;
                    }
                }

                step.session->SendData(
                  data_header.priority, data_header.ttl, step.stream, eflags, std::move(step.data));
                for (auto& chunk : step.pending) {
                    step.session->SendData(
                      data_header.priority, data_header.ttl, step.stream, eflags, std::move(chunk));
                }
                if (step.close_after_send) {
                    if (step.reset_after_send) {
                        step.session->CloseStream(step.stream, StreamClose::kReset);
                    } else {
                        step.session->FinishStream(step.stream);
                    }
                    std::lock_guard lock(info_base_->mutex_);
                    ReleaseDrainedPeerEgress(peer_session_id, data_header.sns_id, step.egress_id);
                }
            });
        }
    }

    std::set<NodeIdValueType> Engine::GetOriginNodeId(FullName full_name)
    {
        return info_base_->GetAnnounceIds(full_name.scope_id, full_name.name_space, full_name.name, false);
    }

    std::vector<NodeIdValueType> Engine::OriginNodes(const TrackName& name)
    {
        const auto collect = [this](const std::set<NodeIdValueType>& ids) {
            std::vector<NodeIdValueType> out;
            for (const auto id : ids) {
                if (id != node_info_.id) {
                    out.push_back(id);
                }
            }
            return out;
        };

        if (!name.name.empty()) {
            auto track = collect(
              info_base_->GetAnnounceIds(name.scope_id, ToNamespace(name.name_space), name.name, true));
            if (!track.empty()) {
                return track;
            }
        }

        // Longest covering namespace first, down to the empty namespace, which covers every track.
        for (auto size = name.name_space.size() + 1; size-- > 0;) {
            const std::vector<std::vector<uint8_t>> prefix(name.name_space.begin(), name.name_space.begin() + size);
            auto covering = collect(info_base_->GetNamespaceAnnounceIds(name.scope_id, ToNamespace(prefix)));
            if (!covering.empty()) {
                return covering;
            }
        }
        return {};
    }

    void Engine::EndSubgroup(TrackKey track, uint64_t group_id, uint64_t subgroup_id, bool reset)
    {
        std::lock_guard lock(info_base_->mutex_);
        const auto key = SubgroupStreamKey(group_id, subgroup_id);
        std::vector<std::pair<TrackKey, PeerSessionId>> finished_drains;

        for (auto it = info_base_->client_fib_.lower_bound({ track, 0 }); it != info_base_->client_fib_.end(); ++it) {
            auto& fib_entry = it->second;

            if (it->first.first != track)
                break;

            if (const auto peer_sess = fib_entry.peer_session.lock()) {
                SPDLOG_LOGGER_TRACE(LOGGER,
                                    "Client end group: {} subgroup: {}, peer_session: {} egress SNS_ID: {}",
                                    group_id,
                                    subgroup_id,
                                    peer_sess->GetSessionId(),
                                    fib_entry.out_sns_id);

                auto stream_it = fib_entry.streams.find(key);
                if (stream_it != fib_entry.streams.end()) {
                    if (reset) {
                        peer_sess->CloseStream(stream_it->second, StreamClose::kReset);
                    } else {
                        peer_sess->FinishStream(stream_it->second);
                    }
                    fib_entry.streams.erase(stream_it);
                    fib_entry.opening.erase(key);
                    if (fib_entry.drain && fib_entry.Idle()) {
                        finished_drains.push_back(it->first);
                    }
                } else {
                    fib_entry.DeferClose(key, reset);
                }
            }
        }

        for (const auto& finished : finished_drains) {
            ReleaseDrainedClient(finished.first, finished.second);
        }
    }

    void Engine::SendData(TrackKey track,
                          uint8_t priority,
                          uint32_t ttl,
                          DataType type,
                          uint64_t group_id,
                          uint64_t subgroup_id,
                          std::shared_ptr<const std::vector<uint8_t>> data,
                          int open_attempts)
    {
        // Same rule as ForwardPeerData: CreateStream waits on the peer connection's packet thread.
        struct Outgoing
        {
            std::shared_ptr<PeerSession> session;
            PeerSessionId session_id{ 0 };
            std::shared_ptr<QuicStream> stream;
            bool open_stream{ false };
            bool close_after_send{ false };
            bool reset_after_send{ false };
            ForwardingBase::StreamKey key{};
            std::shared_ptr<std::vector<uint8_t>> data;
            std::vector<std::shared_ptr<std::vector<uint8_t>>> pending;
            SubscribeNodeSetId sns_id{ 0 };
        };

        std::vector<Outgoing> outgoing;
        SendFlags eflags;

        {
            std::lock_guard lock(info_base_->mutex_);

            DataHeader data_header;
            data_header.type = type;
            data_header.priority = priority;
            data_header.ttl = ttl;
            data_header.track_full_name_hash = track.fullname_hash;
            data_header.scope_id = track.scope_id;

            auto net_data = std::make_shared<std::vector<uint8_t>>(data_header.Serialize());
            net_data->insert(net_data->end(), data->begin(), data->end());

            bool set_sns_id{ false };
            switch (type) {
                case DataType::kDatagram:
                    eflags.reliable = false;
                    set_sns_id = true;
                    break;
                case DataType::kExistingStream:
                    eflags.reliable = true;
                    break;
                case DataType::kNewStream:
                    set_sns_id = true;
                    eflags.reliable = true;
                    break;
                default:
                    // Channel types are sent with SendToNodeChannel.
                    return;
            }

            bool queued{ false };
            bool saw_blocked{ false };
            const bool fresh = type == DataType::kDatagram || type == DataType::kNewStream;

            for (auto it = info_base_->client_fib_.lower_bound({ track, 0 }); it != info_base_->client_fib_.end();
                 ++it) {
                auto& fib_entry = it->second;

                if (it->first.first != track)
                    break;

                const auto peer_sess = fib_entry.peer_session.lock();
                if (!peer_sess) {
                    saw_blocked = true;
                    continue;
                }

                if (fib_entry.drain && fresh) {
                    // The old subgroup may still be finishing here. A new one has to wait until
                    // this egress is current again; dropping it loses the subgroup.
                    saw_blocked = true;
                    continue;
                }

                SPDLOG_LOGGER_TRACE(LOGGER,
                                    "Data object send, peer_session: {} egress SNS_ID: {} tfn_hash: {}",
                                    peer_sess->GetSessionId(),
                                    fib_entry.out_sns_id,
                                    track.fullname_hash);

                Outgoing out;
                out.session = peer_sess;
                out.session_id = it->first.second;
                out.sns_id = fib_entry.out_sns_id;
                out.data = net_data;
                if (set_sns_id) {
                    out.data = std::make_shared<std::vector<uint8_t>>(*net_data);
                    auto sns_id_bytes = BytesOf(fib_entry.out_sns_id);
                    std::copy(sns_id_bytes.rbegin(), sns_id_bytes.rend(), out.data->begin() + 2);
                }

                if (eflags.reliable) {
                    out.key = SubgroupStreamKey(group_id, subgroup_id);
                    auto stream_it = fib_entry.streams.find(out.key);
                    if (stream_it == fib_entry.streams.end()) {
                        if (data_header.type != DataType::kNewStream) {
                            // Same gap as peer forwarding: the stream open is still posted.
                            fib_entry.QueueDuringOpen(out.key, out.data);
                            continue;
                        }
                        out.open_stream = true;
                        // Record the open before releasing the lock. EndSubgroup can run before
                        // the connection thread inserts the stream.
                        fib_entry.ArmOpen(out.key);
                    } else {
                        out.stream = stream_it->second;
                        if (out.stream == nullptr) {
                            continue;
                        }
                    }
                }

                outgoing.push_back(std::move(out));
                queued = true;
            }

            if (!queued && fresh &&
                (saw_blocked || info_base_->subscribes_.find(track) != info_base_->subscribes_.end())) {
                HoldPublish(track, HeldPublish{ priority, ttl, type, group_id, subgroup_id, data });
            }
        }

        for (auto& out : outgoing) {
            auto session = out.session;
            if (!session) {
                continue;
            }
            session->OnConnectionThread(
              [this,
               track,
               priority,
               ttl,
               type,
               group_id,
               subgroup_id,
               data,
               open_attempts,
               eflags,
               out = std::move(out)]() mutable {
                  if (out.open_stream) {
                      auto opened = out.session->CreateStream(priority);
                      std::shared_ptr<QuicStream> discard;
                      {
                          std::lock_guard lock(info_base_->mutex_);
                          const auto fib = info_base_->client_fib_.find({ track, out.session_id });
                          const bool created = opened != nullptr;
                          if (fib == info_base_->client_fib_.end() || !created) {
                              discard = std::move(opened);
                              if (fib != info_base_->client_fib_.end()) {
                                  bool ignored = false;
                                  fib->second.ConsumeOpen(out.key, ignored);
                                  ReleaseDrainedClient(track, out.session_id);
                              }
                          } else {
                              const auto [inserted_it, inserted] = fib->second.streams.try_emplace(out.key, opened);
                              if (!inserted) {
                                  discard = std::move(opened);
                                  out.stream = inserted_it->second;
                              } else {
                                  out.close_after_send =
                                    fib->second.ConsumeOpen(out.key, out.reset_after_send, &out.pending);
                                  out.stream = inserted_it->second;
                                  if (out.close_after_send) {
                                      fib->second.streams.erase(inserted_it);
                                  }
                              }

                              SPDLOG_LOGGER_TRACE(LOGGER,
                                                  "Data object send, peer_session: {} egress SNS_ID: {} tfn_hash: {} "
                                                  "streams: {} data len: {}",
                                                  out.session->GetSessionId(),
                                                  out.sns_id,
                                                  track.fullname_hash,
                                                  fib->second.streams.size(),
                                                  out.data->size());
                          }
                      }
                      if (discard) {
                          out.session->CloseStream(discard, StreamClose::kReset);
                      }
                      if (out.stream == nullptr) {
                          // The open ran before this connection could allocate a stream, or the
                          // session was already closing. Retry on a later turn. If it is still
                          // closed, keep the subgroup until the fallback egress is installed.
                          if (open_attempts < 2) {
                              const auto next = open_attempts + 1;
                              out.session->Defer(
                                [this, track, priority, ttl, type, group_id, subgroup_id, data, next] {
                                    SendData(track, priority, ttl, type, group_id, subgroup_id, data, next);
                                });
                          } else {
                              std::lock_guard lock(info_base_->mutex_);
                              HoldPublish(track, HeldPublish{ priority, ttl, type, group_id, subgroup_id, data });
                          }
                          return;
                      }
                  }

                  out.session->SendData(priority, ttl, out.stream, eflags, out.data);
                  for (auto& chunk : out.pending) {
                      out.session->SendData(priority, ttl, out.stream, eflags, std::move(chunk));
                  }
                  if (out.close_after_send) {
                      if (out.reset_after_send) {
                          out.session->CloseStream(out.stream, StreamClose::kReset);
                      } else {
                          out.session->FinishStream(out.stream);
                      }
                      std::lock_guard lock(info_base_->mutex_);
                      ReleaseDrainedClient(track, out.session_id);
                  }
              });
        }
    }

    // -------------------------------------------------------------
    // Node channels
    // -------------------------------------------------------------

    NodeChannelResult Engine::CreateNodeChannel(NodeIdValueType node_id,
                                                DataType type,
                                                uint8_t priority,
                                                uint32_t ttl_ms)
    {
        if (!IsChannelType(type)) {
            return { NodeChannelStatus::kErrorInvalidDataType, 0 };
        }
        if (ttl_ms != 0 && !QuicConnection::StreamSentOffsetSupported()) {
            return { NodeChannelStatus::kErrorTtlUnsupported, 0 };
        }
        if (node_id == 0 || node_id == node_info_.id) {
            return { NodeChannelStatus::kErrorNoRoute, 0 };
        }

        std::shared_ptr<PeerSession> session;
        std::uint64_t channel_id{ 0 };
        std::shared_ptr<std::vector<uint8_t>> header;
        {
            std::lock_guard ib_lock(info_base_->mutex_);
            session = info_base_->GetBestPeerSession(node_id).lock();
            if (!session || session->Status() != PeerSession::StatusValue::kConnected || session->GetSessionId() == 0) {
                return { NodeChannelStatus::kErrorNoRoute, 0 };
            }

            DataHeader data_header;
            data_header.type = type;
            data_header.sns_id = session->AddNodeChannelSns(node_id, priority);
            data_header.source_node_id = node_info_.id;
            data_header.priority = priority;
            data_header.ttl = ttl_ms;
            header = std::make_shared<std::vector<uint8_t>>(data_header.Serialize());

            channel_id = info_base_->NextLocalStreamId();

            NodeChannel channel;
            channel.node_id = node_id;
            channel.priority = priority;
            channel.ttl_ms = ttl_ms;
            channel.session = session;
            channel.session_id = session->GetSessionId();
            channel.queued_bytes = header->size();
            if (ttl_ms != 0) {
                channel.unsent.push_back(
                  { channel.queued_bytes, std::chrono::steady_clock::now() + std::chrono::milliseconds(ttl_ms) });
            }

            std::lock_guard lock(channel_mutex_);
            auto& use = channel_sns_[{ channel.session_id, node_id }];
            use.session = session;
            ++use.channels;
            channels_.emplace(channel_id, std::move(channel));
        }
        channel_cv_.notify_all();

        SPDLOG_LOGGER_DEBUG(LOGGER,
                            "Node channel {} to node {} via peer session {} type: {} priority: {} ttl: {}",
                            channel_id,
                            NodeId().Value(node_id),
                            session->GetSessionId(),
                            static_cast<int>(type),
                            priority,
                            ttl_ms);

        // CreateStream has to run on the session's packet thread. See SendData.
        session->OnConnectionThread(
          [this, channel_id, session, header] { OpenChannelStream(channel_id, session, header); });

        return { NodeChannelStatus::kOk, channel_id };
    }

    void Engine::OpenChannelStream(std::uint64_t channel_id,
                                   const std::shared_ptr<PeerSession>& session,
                                   std::shared_ptr<std::vector<uint8_t>> header)
    {
        uint8_t priority{ 0 };
        uint32_t ttl_ms{ 0 };
        {
            std::lock_guard lock(channel_mutex_);
            const auto it = channels_.find(channel_id);
            if (it == channels_.end()) {
                return;
            }
            priority = it->second.priority;
            ttl_ms = it->second.ttl_ms;
        }

        auto stream = session->CreateStream(priority);

        bool gone{ false };
        bool close{ false };
        bool reset{ false };
        std::vector<std::shared_ptr<const std::vector<uint8_t>>> pending;
        std::vector<ClosedChannel> closed;
        {
            std::lock_guard lock(channel_mutex_);
            const auto it = channels_.find(channel_id);
            if (it == channels_.end()) {
                // Reset by the TTL or the session teardown while the open was posted.
                gone = true;
            } else if (stream == nullptr) {
                closed.push_back({ channel_id, it->second.node_id, !it->second.closing });
                EraseChannel(it);
            } else {
                it->second.stream = stream;
                pending = std::move(it->second.pending);
                close = it->second.closing;
                reset = it->second.reset;
                if (close) {
                    EraseChannel(it);
                }
            }
        }

        if (stream == nullptr) {
            NotifyChannelsClosed(closed);
            return;
        }
        if (gone || (close && reset)) {
            session->CloseStream(stream, StreamClose::kReset);
            return;
        }

        const SendFlags eflags{ .reliable = true, .close_stream = false };
        session->SendData(priority, ttl_ms, stream, eflags, std::move(header));
        for (auto& chunk : pending) {
            session->SendData(priority, ttl_ms, stream, eflags, std::move(chunk));
        }
        if (close) {
            session->FinishStream(stream);
        }
    }

    NodeChannelStatus Engine::SendToNodeChannel(std::uint64_t channel_id,
                                                std::shared_ptr<const std::vector<uint8_t>> data)
    {
        std::shared_ptr<PeerSession> session;
        std::shared_ptr<QuicStream> stream;
        uint8_t priority{ 0 };
        uint32_t ttl_ms{ 0 };
        {
            std::lock_guard lock(channel_mutex_);
            const auto it = channels_.find(channel_id);
            if (it == channels_.end() || it->second.closing) {
                return NodeChannelStatus::kErrorNotFound;
            }
            if (!data || data->empty()) {
                return NodeChannelStatus::kOk;
            }

            auto& channel = it->second;
            channel.queued_bytes += data->size();
            if (channel.ttl_ms != 0) {
                channel.unsent.push_back(
                  { channel.queued_bytes,
                    std::chrono::steady_clock::now() + std::chrono::milliseconds(channel.ttl_ms) });
            }
            ttl_ms = channel.ttl_ms;

            if (channel.stream == nullptr) {
                channel.pending.push_back(std::move(data));
            } else {
                session = channel.session;
                stream = channel.stream;
                priority = channel.priority;
            }
        }
        if (ttl_ms != 0) {
            channel_cv_.notify_all();
        }

        if (session) {
            session->OnConnectionThread([session, stream, priority, ttl_ms, data = std::move(data)]() mutable {
                session->SendData(
                  priority, ttl_ms, stream, SendFlags{ .reliable = true, .close_stream = false }, std::move(data));
            });
        }
        return NodeChannelStatus::kOk;
    }

    NodeChannelStatus Engine::CloseNodeChannel(std::uint64_t channel_id, bool reset)
    {
        std::shared_ptr<PeerSession> session;
        std::shared_ptr<QuicStream> stream;
        {
            std::lock_guard lock(channel_mutex_);
            if (const auto it = channels_.find(channel_id); it != channels_.end()) {
                if (it->second.closing) {
                    return NodeChannelStatus::kErrorNotFound;
                }
                if (it->second.stream == nullptr) {
                    // OpenChannelStream sends what was queued, then closes.
                    it->second.closing = true;
                    it->second.reset = reset;
                    return NodeChannelStatus::kOk;
                }
                session = it->second.session;
                stream = it->second.stream;
                EraseChannel(it);
            }
        }

        if (session) {
            // Queued behind earlier SendToNodeChannel calls on the same thread.
            session->OnConnectionThread([session, stream, reset] {
                if (reset) {
                    session->CloseStream(stream, StreamClose::kReset);
                } else {
                    session->FinishStream(stream);
                }
            });
            return NodeChannelStatus::kOk;
        }

        // A channel another node opened toward this one. The sender is asked to stop.
        const auto inbound = info_base_->ForgetLocalChannel(channel_id);
        if (!inbound) {
            // Closed from its first OnPeerChannelData. The stop is sent once that callback returns.
            return info_base_->CloseDeliveringChannel(channel_id) ? NodeChannelStatus::kOk
                                                                  : NodeChannelStatus::kErrorNotFound;
        }
        if (const auto ingress = FindPeerSession(inbound->first)) {
            auto ingress_stream = std::make_shared<QuicStream>();
            ingress_stream->id = inbound->second;
            ingress->CloseStream(ingress_stream, StreamClose::kStopSending);
        }
        return NodeChannelStatus::kOk;
    }

    void Engine::EgressStopped(PeerSessionId peer_session_id, uint64_t stream_id)
    {
        std::shared_ptr<PeerSession> origin_session;
        std::shared_ptr<QuicStream> origin_stream;
        std::vector<ClosedChannel> closed;
        {
            std::lock_guard lock(channel_mutex_);
            for (auto it = channels_.begin(); it != channels_.end(); ++it) {
                const auto& channel = it->second;
                if (channel.session_id != peer_session_id || !channel.stream || channel.stream->id != stream_id) {
                    continue;
                }
                origin_session = channel.session;
                origin_stream = channel.stream;
                closed.push_back({ it->first, channel.node_id, !channel.closing });
                EraseChannel(it);
                break;
            }
        }

        if (origin_session) {
            SPDLOG_LOGGER_DEBUG(LOGGER, "Node channel {} stopped by the remote side", closed.front().channel_id);
            origin_session->CloseStream(origin_stream, StreamClose::kReset);
            NotifyChannelsClosed(closed);
            return;
        }

        // A relay forwarding the channel. Reset the egress and pass the stop to the ingress.
        ForwardingBase::ChannelHop hop;
        std::shared_ptr<PeerSession> egress;
        std::shared_ptr<QuicStream> egress_stream;
        {
            std::lock_guard ib_lock(info_base_->mutex_);
            const auto it = info_base_->channel_hops_.find({ peer_session_id, stream_id });
            if (it == info_base_->channel_hops_.end()) {
                return;
            }
            hop = it->second;
            info_base_->channel_hops_.erase(it);

            bool release{ false };
            if (const auto fib = info_base_->peer_fib_.find({ hop.ingress_id, hop.sns_id });
                fib != info_base_->peer_fib_.end()) {
                if (const auto entry = fib->second.find(hop.egress_id); entry != fib->second.end()) {
                    const auto key = IngressStreamKey(hop.ingress_stream_id);
                    if (const auto out = entry->second.streams.find(key); out != entry->second.streams.end()) {
                        egress = entry->second.peer_session.lock();
                        egress_stream = out->second;
                        entry->second.streams.erase(out);
                    }
                    release = entry->second.drain && entry->second.Idle();
                }
            }
            if (release) {
                ReleaseDrainedPeerEgress(hop.ingress_id, hop.sns_id, hop.egress_id);
            }
        }

        if (egress && egress_stream) {
            egress->CloseStream(egress_stream, StreamClose::kReset);
        }
        if (const auto ingress = FindPeerSession(hop.ingress_id)) {
            auto ingress_stream = std::make_shared<QuicStream>();
            ingress_stream->id = hop.ingress_stream_id;
            ingress->CloseStream(ingress_stream, StreamClose::kStopSending);
        }
    }

    void Engine::EraseChannel(std::map<std::uint64_t, NodeChannel>::iterator it)
    {
        const auto use = channel_sns_.find({ it->second.session_id, it->second.node_id });
        if (use != channel_sns_.end() && use->second.channels > 0 && --use->second.channels == 0) {
            use->second.idle_since = std::chrono::steady_clock::now();
        }
        channels_.erase(it);
    }

    void Engine::NotifyChannelsClosed(const std::vector<ClosedChannel>& closed)
    {
        auto* delegate = LoadDelegate();
        if (delegate == nullptr) {
            return;
        }
        for (const auto& channel : closed) {
            if (channel.notify) {
                delegate->OnPeerChannelClosed(channel.node_id, channel.channel_id, true);
            }
        }
    }

    void Engine::CloseSessionChannels(PeerSessionId session_id,
                                      const std::shared_ptr<PeerSession>& session,
                                      const ForwardingBase::SessionPurge& purged)
    {
        // A dialer can report its close after the connection is cleared, with session id 0.
        auto on_session = [&](PeerSessionId id, const std::shared_ptr<PeerSession>& other) {
            return (session_id != 0 && id == session_id) || (session && other == session);
        };

        std::vector<ClosedChannel> closed;
        {
            std::lock_guard lock(channel_mutex_);
            for (auto it = channels_.begin(); it != channels_.end();) {
                if (!on_session(it->second.session_id, it->second.session)) {
                    ++it;
                    continue;
                }
                closed.push_back({ it->first, it->second.node_id, !it->second.closing });
                const auto next = std::next(it);
                EraseChannel(it);
                it = next;
            }
            std::erase_if(channel_sns_,
                          [&](const auto& use) { return on_session(use.first.first, use.second.session.lock()); });
        }
        NotifyChannelsClosed(closed);

        for (const auto& hop : purged.channel_hops) {
            if (hop.egress_id == session_id) {
                // The path toward the target is gone. Ask the sender to stop.
                if (const auto ingress = FindPeerSession(hop.ingress_id)) {
                    auto stream = std::make_shared<QuicStream>();
                    stream->id = hop.ingress_stream_id;
                    ingress->CloseStream(stream, StreamClose::kStopSending);
                }
            } else if (const auto egress = FindPeerSession(hop.egress_id)) {
                // The sender's path is gone. The target will not get a close from upstream.
                auto stream = std::make_shared<QuicStream>();
                stream->id = hop.egress_stream_id;
                egress->CloseStream(stream, StreamClose::kReset);
            }
        }
    }

    void Engine::ExpireChannelSns(std::chrono::steady_clock::time_point now)
    {
        std::lock_guard ib_lock(info_base_->mutex_);
        std::lock_guard lock(channel_mutex_);
        for (auto it = channel_sns_.begin(); it != channel_sns_.end();) {
            if (it->second.channels != 0 || now - it->second.idle_since < kChannelSnsLinger) {
                ++it;
                continue;
            }
            if (const auto session = it->second.session.lock()) {
                session->RemoveNodeChannelSns(it->first.second);
            }
            it = channel_sns_.erase(it);
        }
    }

    void Engine::ChannelTtlThread()
    {
        struct Check
        {
            std::uint64_t channel_id{ 0 };
            std::shared_ptr<PeerSession> session;
            std::shared_ptr<QuicStream> stream;
            std::optional<std::uint64_t> sent;
        };

        // Retry interval when the packet thread does not report a sent offset.
        constexpr auto kRetry = std::chrono::milliseconds(50);

        std::unique_lock lock(channel_mutex_);
        while (!stop_) {
            auto next = std::chrono::steady_clock::time_point::max();
            for (const auto& [_, channel] : channels_) {
                if (!channel.unsent.empty()) {
                    next = (std::min)(next, channel.unsent.front().deadline);
                }
            }
            if (next == std::chrono::steady_clock::time_point::max()) {
                channel_cv_.wait_for(lock, std::chrono::seconds(1));
            } else {
                channel_cv_.wait_until(lock, next);
            }
            if (stop_) {
                break;
            }

            const auto now = std::chrono::steady_clock::now();
            std::vector<Check> checks;
            for (const auto& [id, channel] : channels_) {
                if (!channel.unsent.empty() && channel.unsent.front().deadline <= now) {
                    checks.push_back({ id, channel.session, channel.stream, std::nullopt });
                }
            }
            if (checks.empty()) {
                continue;
            }

            // The offset is read on the packet thread, which can take channel_mutex_.
            lock.unlock();
            for (auto& check : checks) {
                if (check.stream) {
                    check.sent = check.session->StreamSentOffset(check.stream);
                }
            }

            std::vector<ClosedChannel> closed;
            std::vector<std::pair<std::shared_ptr<PeerSession>, std::shared_ptr<QuicStream>>> resets;
            lock.lock();
            for (const auto& check : checks) {
                const auto it = channels_.find(check.channel_id);
                if (it == channels_.end()) {
                    continue;
                }
                auto& channel = it->second;
                if (channel.stream != check.stream) {
                    // The stream opened after the check was taken. Read it on the next pass.
                    continue;
                }
                if (check.stream && !check.sent) {
                    channel.unsent.front().deadline = std::chrono::steady_clock::now() + kRetry;
                    continue;
                }

                const auto sent = check.sent.value_or(0);
                while (!channel.unsent.empty() && channel.unsent.front().end_offset <= sent) {
                    channel.unsent.pop_front();
                }
                if (channel.unsent.empty() || channel.unsent.front().deadline > now) {
                    continue;
                }

                SPDLOG_LOGGER_INFO(LOGGER,
                                   "Node channel {} to node {} reset: {} of {} bytes sent within ttl {} ms",
                                   check.channel_id,
                                   NodeId().Value(channel.node_id),
                                   sent,
                                   channel.unsent.front().end_offset,
                                   channel.ttl_ms);
                closed.push_back({ check.channel_id, channel.node_id, !channel.closing });
                if (channel.stream) {
                    resets.emplace_back(channel.session, channel.stream);
                }
                EraseChannel(it);
            }
            lock.unlock();

            for (const auto& [session, stream] : resets) {
                session->CloseStream(stream, StreamClose::kReset);
            }
            NotifyChannelsClosed(closed);
            lock.lock();
        }
    }

    void Engine::Unsubscribe(TrackKey track)
    {
        if (auto si = info_base_->GetSubscribe(track, node_info_.id)) {
            const auto seq_before = si->details.seq;
            for (const auto& sess : client_peer_sessions_) {
                SPDLOG_LOGGER_DEBUG(LOGGER,
                                    "Sending subscribe withdraw fullname: {} peer_session_id: {}",
                                    si->details.track_hash.track_fullname_hash,
                                    sess.first);
                sess.second->SendSubscribeInfo(*si, true);
            }

            for (const auto& sess : server_peer_sessions_) {
                SPDLOG_LOGGER_DEBUG(LOGGER,
                                    "Sending subscribe withdraw fullname: {} peer_session_id: {}",
                                    si->details.track_hash.track_fullname_hash,
                                    sess.first);
                sess.second->SendSubscribeInfo(*si, true);
            }

            // The withdrawal carries the next sequence. Keep that value after the entry is gone
            // so a delayed advertisement cannot restore the subscribe.
            AdvanceSeqIfUnchanged(*si, seq_before);
            if (!info_base_->RemoveSubscribe(*si)) {
                info_base_->RemoveSubscribe(*si, true);
            }
            SaveSubscribeSequences();
        }
    }

    void Engine::UpdateSubscribe(const TrackName& track_name, const SubscribeParams& params)
    {
        const auto track_full_name = ToFullName(track_name);
        const auto th = TrackHash(track_full_name);

        if (auto si =
              info_base_->GetSubscribe(TrackKey{ track_full_name.scope_id, th.track_fullname_hash }, node_info_.id)) {
            ApplySubscribeAttributes(*si, params);

            const auto seq_before = si->details.seq;
            for (const auto& sess : client_peer_sessions_) {
                SPDLOG_LOGGER_DEBUG(LOGGER,
                                    "Sending subscribe update fullname: {} peer_session_id: {} priority: {} "
                                    "delivery_timeout: {} expires: {} forward: {} new_group: {}",
                                    th.track_fullname_hash,
                                    sess.first,
                                    params.priority,
                                    params.delivery_timeout_ms,
                                    params.expires_ms,
                                    params.forward,
                                    params.new_group_request_id.has_value() ? *params.new_group_request_id : -1);
                sess.second->SendSubscribeInfo(*si, false);
            }

            for (const auto& sess : server_peer_sessions_) {
                SPDLOG_LOGGER_DEBUG(LOGGER,
                                    "Sending subscribe update fullname: {} peer_session_id: {} priority: {} "
                                    "delivery_timeout: {} expires: {} forward: {} new_group: {}",
                                    th.track_fullname_hash,
                                    sess.first,
                                    params.priority,
                                    params.delivery_timeout_ms,
                                    params.expires_ms,
                                    params.forward,
                                    params.new_group_request_id.has_value() ? *params.new_group_request_id : -1);
                sess.second->SendSubscribeInfo(*si, false);
            }

            AdvanceSeqIfUnchanged(*si, seq_before);
            info_base_->AddSubscribe(*si);
            SaveSubscribeSequences();
        }
    }

    void Engine::Subscribe(const TrackName& track_name, const SubscribeParams& params)
    {
        const auto track_full_name = ToFullName(track_name);
        SubscribeInfo si;

        si.details.track_hash = TrackHash(track_full_name);
        si.track.fullname_hash = si.details.track_hash.track_fullname_hash;
        si.track.scope_id = track_full_name.scope_id;
        si.track.name_space = track_full_name.name_space;
        si.track.name = track_full_name.name;
        si.track.source_node_id = node_info_.id;
        if (const auto previous = info_base_->StoredSequence(si.track.Key(), node_info_.id)) {
            si.details.seq = *previous;
        }
        if (const auto epoch = info_base_->StoredEpoch(si.track.Key(), node_info_.id)) {
            si.details.epoch = *epoch;
        }
        ApplySubscribeAttributes(si, params);

        const auto seq_before = si.details.seq;
        for (const auto& sess : client_peer_sessions_) {
            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Sending subscribe fullname: {} peer_session_id: {}",
                                si.details.track_hash.track_fullname_hash,
                                sess.first);
            sess.second->SendSubscribeInfo(si, false);
        }

        for (const auto& sess : server_peer_sessions_) {
            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Sending subscribe fullname: {} peer_session_id: {}",
                                si.details.track_hash.track_fullname_hash,
                                sess.first);
            sess.second->SendSubscribeInfo(si, false);
        }

        AdvanceSeqIfUnchanged(si, seq_before);
        info_base_->AddSubscribe(si);
        SaveSubscribeSequences();
    }

    void Engine::Announce(const TrackName& track_name, Announcement kind, Encoding encoding, bool withdraw)
    {
        std::unique_lock lock(info_base_->mutex_);
        const auto track_full_name = ToFullName(track_name);
        const bool publish_namespace = kind == Announcement::kNamespace;
        AnnounceInfo ai;

        ai.track.name_space = track_full_name.name_space;
        ai.track.name = track_full_name.name;
        ai.track.source_node_id = node_info_.id;
        ai.details.flags = publish_namespace ? 1 : 0;

        auto th = TrackHash(track_full_name);
        ai.track.fullname_hash = th.track_fullname_hash;
        ai.track.scope_id = track_full_name.scope_id;

        if (const auto stored = info_base_->announces_.find(ai.track.Key()); stored != info_base_->announces_.end()) {
            if (const auto source = stored->second.find(node_info_.id); source != stored->second.end()) {
                if (!withdraw && source->second.details.encoding != encoding) {
                    SPDLOG_LOGGER_WARN(LOGGER,
                                       "Ignoring announce encoding {} for fullname: {}; publisher already uses {}",
                                       static_cast<int>(encoding),
                                       th.track_fullname_hash,
                                       static_cast<int>(source->second.details.encoding));
                    return;
                }
                if (withdraw) {
                    encoding = source->second.details.encoding;
                }
            }
        }
        ai.details.encoding = encoding;

        if (not withdraw) {
            info_base_->AddAnnounce(ai);
        } else {
            info_base_->RemoveAnnounce(ai);
            if (!publish_namespace) {
                // The publisher is gone. Finish egress streams now. Waiting for the subscriber
                // to withdraw leaves them in the forwarding table, so active_streams never drops.
                for (auto it = info_base_->client_fib_.lower_bound({ ai.track.Key(), 0 });
                     it != info_base_->client_fib_.end() && it->first.first == ai.track.Key();
                     ++it) {
                    CloseFibStreams(it->second);
                }
            }
        }

        for (const auto& sess : client_peer_sessions_) {
            SPDLOG_LOGGER_DEBUG(
              LOGGER,
              "Sending namespace hash: {} name hash: {} full_name_hash: {} to peer_session_id: {} withdraw: {}",
              th.track_namespace_hash,
              th.track_name_hash,
              th.track_fullname_hash,
              sess.first,
              withdraw);

            sess.second->SendAnnounceInfo(ai, withdraw);
        }

        for (const auto& sess : server_peer_sessions_) {
            SPDLOG_LOGGER_DEBUG(
              LOGGER,
              "Sending namespace hash: {} name hash: {} full_name_hash: {} to peer_session_id: {} withdraw: {}",
              th.track_namespace_hash,
              th.track_name_hash,
              th.track_fullname_hash,
              sess.first,
              withdraw);

            sess.second->SendAnnounceInfo(ai, withdraw);
        }

        if (not withdraw) {
            uint64_t update_ref = rand();
            // Reported after the walk, so a callback into the peer manager cannot change subscribes_ under it.
            std::vector<SubscribeInfo> to_notify;

            // TODO: change to not iterate over all subscribes to find a match
            for (const auto& [ftn, sub_map] : info_base_->subscribes_) {

                if (sub_map.empty())
                    continue;

                for (const auto& si_it : sub_map) {
                    if (si_it.first == node_info_.id)
                        continue;
                    const auto& sub_info = si_it.second;

                    if (sub_info.track.scope_id == ai.track.scope_id &&
                        track_full_name.name_space.HasSamePrefix(sub_info.track.name_space)) {

                        if (sub_info.track.source_node_id == node_info_.id)
                            continue;

                        auto bp_it = info_base_->nodes_best_.find(sub_info.track.source_node_id);
                        if (bp_it != info_base_->nodes_best_.end()) {
                            const auto& peer_session = bp_it->second.lock();
                            SPDLOG_LOGGER_DEBUG(LOGGER,
                                                "Best peer session for subscribe fullname: {} source_node: {} is "
                                                "via peer_session_id: {}",
                                                sub_info.details.track_hash.track_fullname_hash,
                                                sub_info.track.source_node_id,
                                                peer_session->GetSessionId());

                            if (auto [sns_id, is_new] = peer_session->AddSubscribeSourceNode(
                                  sub_info.track.Key(), sub_info.track.source_node_id, sub_info.details.priority);
                                is_new) {
                                SPDLOG_LOGGER_INFO(
                                  LOGGER,
                                  "New source added to peer session for subscribe fullname: {} source_node: {} is "
                                  "via peer_session_id: {} sns_id: {}",
                                  sub_info.details.track_hash.track_fullname_hash,
                                  sub_info.track.source_node_id,
                                  peer_session->GetSessionId(),
                                  sns_id);

                                if (auto [_, is_new] = info_base_->client_fib_.try_emplace(
                                      { sub_info.track.Key(), peer_session->GetSessionId() },
                                      ForwardingBase::FibEntry{ update_ref, {}, sns_id, bp_it->second });
                                    is_new) {
                                    SPDLOG_LOGGER_INFO(LOGGER,
                                                       "New subscribe fullname: {} added to client fib",
                                                       sub_info.details.track_hash.track_fullname_hash);
                                }
                            }
                        }

                        to_notify.push_back(sub_info);
                    }
                }
            }

            for (const auto& sub_info : to_notify) {
                SPDLOG_LOGGER_INFO(LOGGER,
                                   "Notifying delegate of subscribe fullname: {}",
                                   sub_info.details.track_hash.track_fullname_hash);
                subscribe_events_.push_back([name = ToTrackName(sub_info.track),
                                             track_hash = sub_info.details.track_hash.track_fullname_hash,
                                             params = ToParams(sub_info)](Delegate& delegate) {
                    delegate.OnPeerSubscribe(name, track_hash, params);
                });
            }
        }

        ReportSubscribeEvents(lock);
    }

    // -------------------------------------------------------------
    // Peer Manager
    // -------------------------------------------------------------

    Engine::Engine(Config config)
      : info_base_(std::make_shared<ForwardingBase>())
      , config_(std::move(config))
    {
        if (!config_.logger) {
            const auto name = "moq-fabric-" + config_.node_id;
            config_.logger = spdlog::get(name);
            if (!config_.logger) {
                config_.logger = spdlog::stdout_color_mt(name);
            }
        }
        SPDLOG_LOGGER_INFO(LOGGER, "moq-fabric version {}", LibraryVersion());
        SPDLOG_LOGGER_INFO(
          LOGGER, "Fabric manager Node ID: {} listening port: {}", config_.node_id, config_.listen_port);

        node_info_.contact = config_.node_id;
        node_info_.id = std::hash<std::string>{}(config_.node_id);
        node_info_.type = config_.node_type;
        node_info_.metric = config_.node_metric;
        info_base_->SetLocalNode(node_info_.id);
        LoadSubscribeSequences();

        check_thr_ = std::thread(&Engine::CheckThread, this, static_cast<int>(config_.check_interval_ms));
        channel_ttl_thr_ = std::thread(&Engine::ChannelTtlThread, this);

        server_endpoint_ = QuicEndpoint::Listen(config_.tls_cert_filename,
                                                config_.tls_key_filename,
                                                config_.listen_port,
                                                [this](const auto& connection) { NewPeerConnection(connection); });

        for (const auto& [host, port] : config_.peers) {
            CreatePeerSession(host, port);
        }
    }

    void Engine::SetDelegate(Delegate* delegate)
    {
        delegate_.store(delegate, std::memory_order_release);
    }

    Engine::~Engine()
    {
        // Stop threads
        stop_ = true;

        SPDLOG_LOGGER_INFO(LOGGER, "Closing peer manager threads");

        if (check_thr_.joinable())
            check_thr_.join();

        {
            std::lock_guard lock(channel_mutex_);
            channel_cv_.notify_all();
        }
        if (channel_ttl_thr_.joinable())
            channel_ttl_thr_.join();

        // Callbacks keep a session alive and can run after the map releases it. Disconnect joins
        // outbound packet loops first, while this engine is still intact for those callbacks.
        // Releasing the last reference is not enough: a posted keep-alive or another thread can
        // still own the session, so ~PeerSession would not run here.
        //
        // The server packet loop runs until the endpoint shuts down below, and it inserts and
        // erases sessions under mutex_. Move the sessions out and clear the maps under that lock.
        // Disconnect and ~PeerSession both wait on the packet thread, and an accept or a delegate
        // there can take mutex_, so neither runs until the lock is released.
        std::vector<std::shared_ptr<PeerSession>> sessions;
        {
            std::lock_guard lock(mutex_);
            sessions.reserve(client_peer_sessions_.size() + server_peer_sessions_.size());
            for (auto& [_, sess] : client_peer_sessions_) {
                sessions.push_back(std::move(sess));
            }
            for (auto& [_, sess] : server_peer_sessions_) {
                sessions.push_back(std::move(sess));
            }
            client_peer_sessions_.clear();
            server_peer_sessions_.clear();
        }
        for (const auto& sess : sessions) {
            sess->Disconnect();
        }
        // An accept after the clear stays in the map until member teardown. Shutdown below stops
        // the server loop first, so its destructor does not wait on the packet thread.
        sessions.clear();
        StopDeferred();

        if (server_endpoint_ != nullptr) {
            server_endpoint_->Shutdown();
            server_endpoint_.reset();
        }

        SPDLOG_LOGGER_INFO(LOGGER, "Closed peer manager stopped");
    }

    void Engine::SnsReceived(PeerSession& peer_session, const SubscribeNodeSet& sns, bool withdraw)
    {
        uint64_t update_ref = rand();

        std::unique_lock engine_lock(mutex_);
        std::unique_lock ib_lock(info_base_->mutex_);

        if (withdraw) {
            // The control stream can pass the object streams. The SNS stays until the streams that use it end.
            if (peer_session.ReceivingOn(sns.id)) {
                info_base_->withdrawn_sns_.emplace(peer_session.GetSessionId(), sns.id);
            } else {
                DropIngressSns(peer_session.GetSessionId(), sns.id);
            }
            return;
        }
        info_base_->withdrawn_sns_.erase({ peer_session.GetSessionId(), sns.id });

        auto [fib_it, new_ingress] = info_base_->peer_fib_.try_emplace({ peer_session.GetSessionId(), sns.id });
        if (new_ingress) {
            SPDLOG_LOGGER_DEBUG(
              LOGGER, "New ingress SNS peer session: {} sns id: {}", peer_session.GetSessionId(), sns.id);

            for (const auto& node_id : sns.nodes) {

                if (node_id == node_info_.id) {
                    // Self
                    fib_it->second[0] = ForwardingBase::FibEntry{ update_ref, {} };
                    continue;
                }

                auto peer_sess_weak = info_base_->GetBestPeerSession(node_id);
                if (auto peer_sess = peer_sess_weak.lock()) {

                    const auto [out_sns_id, out_new] =
                      peer_sess->AddPeerSnsSourceNode(peer_session.GetSessionId(), sns.id, node_id, sns.priority);

                    // Update or create fib record
                    fib_it->second[peer_sess->GetSessionId()] =
                      ForwardingBase::FibEntry{ update_ref, {}, out_sns_id, peer_sess_weak };
                }
            }
        }

        else { // Existing
            SPDLOG_LOGGER_DEBUG(
              LOGGER, "Update to ingress SNS peer session: {} sns id: {}", peer_session.GetSessionId(), sns.id);

            for (const auto& node_id : sns.nodes) {
                if (node_id == node_info_.id) {
                    // Self
                    fib_it->second[0] = ForwardingBase::FibEntry{ update_ref, {} };
                    continue;
                }

                auto peer_sess_weak = info_base_->GetBestPeerSession(node_id);

                if (auto peer_sess = peer_sess_weak.lock()) {
                    auto it = fib_it->second.find(peer_sess->GetSessionId());
                    if (it == fib_it->second.end()) {
                        // New entry
                        const auto [o_sns_id, __] =
                          peer_sess->AddPeerSnsSourceNode(peer_session.GetSessionId(), sns.id, node_id, sns.priority);

                        fib_it->second[peer_sess->GetSessionId()] =
                          ForwardingBase::FibEntry{ update_ref, {}, o_sns_id, peer_sess_weak };

                        SPDLOG_LOGGER_DEBUG(LOGGER,
                                            "SNS added peer session: {} sns id: {} added source node_id: {}",
                                            peer_sess->GetSessionId(),
                                            o_sns_id,
                                            NodeId().Value(node_id));

                    } else {
                        // Existing entry. Keep the egress streams already carrying this subgroup.
                        // Replacing the entry drops that map, and later objects are discarded until a new stream.
                        const auto [o_sns_id, is_new] =
                          peer_sess->AddPeerSnsSourceNode(peer_session.GetSessionId(), sns.id, node_id, sns.priority);
                        if (is_new) {
                            SPDLOG_LOGGER_DEBUG(LOGGER,
                                                "SNS update peer session: {} sns id: {} added source node_id: {}",
                                                it->second.peer_session.lock()->GetSessionId(),
                                                o_sns_id,
                                                NodeId().Value(node_id));
                        }

                        it->second.update_ref = update_ref;
                        it->second.out_sns_id = o_sns_id;
                        it->second.peer_session = peer_sess_weak;
                        // The subscriber is on this egress again. An older subgroup may still
                        // be open here; the next subgroup must be accepted, not skipped.
                        it->second.drain = false;
                    }
                }
            }

            // Nodes dropped from this SNS must leave the egress set. Entries refreshed above
            // still name every node they had. New streams then follow the reduced set.
            for (auto& [peer_sess_id, entry] : fib_it->second) {
                if (entry.update_ref != update_ref || peer_sess_id == 0) {
                    continue;
                }
                const auto out_peer = entry.peer_session.lock();
                if (!out_peer) {
                    continue;
                }
                const auto current = out_peer->FindPeerSns(peer_session.GetSessionId(), sns.id);
                if (!current) {
                    continue;
                }
                std::vector<NodeIdValueType> dropped;
                for (const auto node_id : current->nodes) {
                    if (!sns.nodes.contains(node_id)) {
                        dropped.push_back(node_id);
                    }
                }
                for (const auto node_id : dropped) {
                    out_peer->RemovePeerSnsSourceNode(peer_session.GetSessionId(), sns.id, node_id);
                }
            }

            // An egress the new set does not use keeps streams it already opened. Removing it
            // here would drop the rest of those streams. New streams skip a drained egress.
            std::vector<PeerSessionId> remove_peers;
            for (auto& [peer_sess_id, entry] : fib_it->second) {
                if (entry.update_ref == update_ref)
                    continue;

                if (!entry.Idle()) {
                    entry.drain = true;
                    SPDLOG_LOGGER_DEBUG(LOGGER,
                                        "SNS update draining peer session: {} sns id: {} open streams: {}",
                                        peer_sess_id,
                                        entry.out_sns_id,
                                        entry.streams.size());
                    continue;
                }

                SPDLOG_LOGGER_DEBUG(
                  LOGGER, "SNS update remove peer session: {} sns id: {}", peer_sess_id, entry.out_sns_id);

                if (const auto peer_sess = entry.peer_session.lock()) {
                    peer_sess->RemovePeerSnsSourceNode(peer_session.GetSessionId(), sns.id, 0);
                }

                remove_peers.push_back(peer_sess_id);
            }

            for (const auto& peer_sess_id : remove_peers) {
                fib_it->second.erase(peer_sess_id);
            }
        }

        // A datagram can pass the control stream. Replay anything that arrived before this SNS.
        // ForwardPeerData may wait on another connection's packet thread to open a stream, so both
        // locks have to be released first. Holding them across that wait stalls the other thread.
        auto pending = peer_session.TakePending(sns.id);
        ib_lock.unlock();
        engine_lock.unlock();

        for (auto& item : pending) {
            ForwardPeerData(peer_session.GetSessionId(),
                            item.is_new_stream,
                            item.stream_id,
                            item.header,
                            item.data,
                            item.data_offset,
                            item.flags,
                            0,
                            item.egress_retry);
        }
    }

    void Engine::ForwardingBaseSyncPeer(PeerSession& peer_session)
    {
        std::lock_guard _(mutex_);

        SendKnownNodes(peer_session);

        // Application threads change these tables under info_base_->mutex_ only. Send from a copy so
        // the sends do not run under that lock.
        decltype(info_base_->announces_) announces;
        decltype(info_base_->subscribes_) subscribes;
        {
            std::lock_guard lock(info_base_->mutex_);
            announces = info_base_->announces_;
            subscribes = info_base_->subscribes_;
        }

        for (const auto& [th, anno_item] : announces) {
            for (const auto& [_, anno_info] : anno_item) {
                if (peer_session.remote_node_info_.id == anno_info.track.source_node_id)
                    continue; // Skip, don't send self or remote to self

                for (const auto& message : AnnounceMessages(anno_info)) {
                    peer_session.SendAnnounceInfo(message);
                }
            }
        }

        // Send all subscribes
        for (auto& [tfh, sub_item] : subscribes) {
            for (auto& [_, sub_info] : sub_item) {
                if (peer_session.remote_node_info_.id == sub_info.track.source_node_id)
                    continue; // Skip, don't send self or remote to self

                peer_session.SendSubscribeInfo(sub_info, false, false);
            }
        }
    }

    void Engine::PropagateNodeInfo(PeerSessionId peer_session_id, const NodeInfo& node_info, bool withdraw)
    {
        std::lock_guard _(mutex_);

        auto send_one = [&](const std::shared_ptr<PeerSession>& peer_session) {
            if (peer_session->remote_node_info_.id == node_info.id) {
                return;
            }
            auto outbound = node_info;
            if (!outbound.path.empty() && outbound.path.back().id == node_info_.id) {
                outbound.path.back().metric = peer_session->AdvertisedMetric();
            }
            peer_session->SendNodeInfo(outbound, withdraw);
        };

        auto server_it = server_peer_sessions_.find(peer_session_id);
        if (server_it != server_peer_sessions_.end()) {
            send_one(server_it->second);
            return;
        }

        auto client_it = client_peer_sessions_.find(peer_session_id);
        if (client_it != client_peer_sessions_.end()) {
            send_one(client_it->second);
            return;
        }
    }

    void Engine::PropagateNodeInfo(const NodeInfo& node_info, bool withdraw)
    {
        auto skip_node = [](const NodeInfo& node_a, const NodeInfo& node_b) -> bool {
            if (node_a.id == node_b.id || node_b.id == 0 || node_a.id == 0)
                return true;

            for (auto& npi : node_a.path) {
                if (npi.id == node_b.id) {
                    return true;
                }
            }

            return false;
        };

        std::lock_guard _(mutex_);

        // Advertise node info to peer
        for (auto& [_, peer_session] : client_peer_sessions_) {
            if (skip_node(node_info, peer_session->remote_node_info_))
                continue;

            auto outbound = node_info;
            if (!outbound.path.empty() && outbound.path.back().id == node_info_.id) {
                outbound.path.back().metric = peer_session->AdvertisedMetric();
            }
            peer_session->SendNodeInfo(outbound, withdraw);

            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Sending node info; id: {} contact: {} --> remote id: {} contact: {} withdraw: {}",
                                node_info.id,
                                node_info.contact,
                                peer_session->remote_node_info_.id,
                                peer_session->remote_node_info_.contact,
                                withdraw);
        }

        for (auto& [_, peer_session] : server_peer_sessions_) {
            if (skip_node(node_info, peer_session->remote_node_info_))
                continue;

            auto outbound = node_info;
            if (!outbound.path.empty() && outbound.path.back().id == node_info_.id) {
                outbound.path.back().metric = peer_session->AdvertisedMetric();
            }
            peer_session->SendNodeInfo(outbound, withdraw);

            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Sending node info; id: {} contact: {} --> remote id: {} --> contact: {} withdraw: {}",
                                node_info.id,
                                node_info.contact,
                                peer_session->remote_node_info_.id,
                                peer_session->remote_node_info_.contact,
                                withdraw);
        }
    }

    inline std::shared_ptr<PeerSession> Engine::GetPeerSession(const PeerSessionId peer_session_id)
    {
        auto s_peer_it = server_peer_sessions_.find(peer_session_id);
        if (s_peer_it != server_peer_sessions_.end()) {
            return s_peer_it->second;
        }

        auto c_peer_it = client_peer_sessions_.find(peer_session_id);
        if (c_peer_it != client_peer_sessions_.end()) {
            return c_peer_it->second;
        }

        throw std::invalid_argument("Peer session id does not exist");
    }

    std::shared_ptr<PeerSession> Engine::FindPeerSession(const PeerSessionId peer_session_id)
    {
        std::lock_guard lock(mutex_);
        if (const auto it = server_peer_sessions_.find(peer_session_id); it != server_peer_sessions_.end()) {
            return it->second;
        }
        if (const auto it = client_peer_sessions_.find(peer_session_id); it != client_peer_sessions_.end()) {
            return it->second;
        }
        return nullptr;
    }

    void Engine::SendKnownNodes(PeerSession& peer_session)
    {
        decltype(info_base_->nodes_) nodes;
        {
            std::lock_guard lock(info_base_->mutex_);
            nodes = info_base_->nodes_;
        }

        for (auto [key, node_item] : nodes) {
            if (key.first == peer_session.node_info_.id || key.second == peer_session.GetSessionId() ||
                key.first == peer_session.remote_node_info_.id)
                continue; // Skip, node is self, learned from peer, or peer is the node info

            bool skip{ false };
            for (auto& npi : node_item.node_info.path) {
                if (npi.id == peer_session.remote_node_info_.id) {
                    skip = true;
                    break; // Skip, remote peer is in path
                }
            }

            if (skip)
                continue;

            node_item.node_info.path.push_back(peer_session.ForwardPathItem());
            peer_session.SendNodeInfo(node_item.node_info);
        }
    }

    void Engine::RecomputeBestPaths()
    {
        std::vector<NodeIdValueType> changed;
        {
            std::lock_guard lock(info_base_->mutex_);
            std::vector<NodeIdValueType> ids;
            NodeIdValueType previous{ 0 };
            bool any{ false };
            for (const auto& [key, _] : info_base_->nodes_) {
                if (!any || key.first != previous) {
                    ids.push_back(key.first);
                    previous = key.first;
                    any = true;
                }
            }
            for (const auto id : ids) {
                if (info_base_->SelectBestNode(id)) {
                    changed.push_back(id);
                }
            }
        }

        for (const auto id : changed) {
            MoveSubscriberToBest(id);
        }
    }

    void Engine::UpdateSessionMetric(const std::shared_ptr<PeerSession>& session, std::uint64_t metric)
    {
        const auto before = session->AdvertisedMetric();
        session->SetSessionMetric(metric);
        if (session->AdvertisedMetric() == before) {
            return;
        }

        // The local table has to move before the advertisement, so subscribers leave this session
        // even if the peer has not applied the new metric yet.
        RecomputeBestPaths();

        if (session->Status() != PeerSession::StatusValue::kConnected) {
            return;
        }

        SPDLOG_LOGGER_INFO(LOGGER,
                           "Advertising node metric {} on peer session {} (was {})",
                           session->AdvertisedMetric(),
                           session->GetSessionId(),
                           before);
        session->SendNodeInfo(session->LocalNodeAdvertisement());
        std::lock_guard lock(mutex_);
        SendKnownNodes(*session);
    }

    bool Engine::CreatePeerSession(const std::string& host, uint16_t port, std::optional<std::uint64_t> metric)
    {
        auto peer_sess = std::make_shared<PeerSession>(false, config_, node_info_, host, port, *this);
        if (metric.has_value()) {
            peer_sess->SetSessionMetric(*metric);
        }
        peer_sess->Connect();
        auto key = peer_sess->GetSessionId();

        bool duplicate{ false };
        {
            std::lock_guard lock(mutex_);
            for (const auto& [_, session] : client_peer_sessions_) {
                if (session && session->peer_host_ == host && session->peer_port_ == port) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                if (key == 0) {
                    key = next_placeholder_--;
                }
                client_peer_sessions_.emplace(key, peer_sess);
            }
        }

        if (duplicate) {
            peer_sess->Disconnect();
            return false;
        }

        peer_sess->Begin();
        return true;
    }

    void Engine::LoadSubscribeSequences()
    {
        if (config_.node_id.empty()) {
            return;
        }

        try {
            const auto rows = LoadSubscribeSequenceFile(SubscribeSequencePath(config_));
            for (const auto& row : rows) {
                info_base_->SeedSequence(row.track, node_info_.id, row.seq, row.epoch);
            }
        } catch (const std::exception&) {
            // A missing or unreadable sequence file starts the counter at zero.
        }
    }

    void Engine::SaveSubscribeSequences()
    {
        if (config_.node_id.empty()) {
            return;
        }

        try {
            const auto path = SubscribeSequencePath(config_);
            const auto rows = info_base_->SequencesFor(node_info_.id);
            std::error_code ec;
            if (rows.empty() && !std::filesystem::exists(path, ec)) {
                return;
            }
            SaveSubscribeSequenceFile(path, rows);
        } catch (const std::exception&) {
            // The in-memory sequence still works for this process.
        }
    }

    void Engine::RelayLiveSubscribe(PeerSessionId from, SubscribeInfo& subscribe_info)
    {
        const auto hash = subscribe_info.track.Key();
        const auto subscriber = subscribe_info.track.source_node_id;

        std::vector<NodeIdValueType> publishers;
        if (const auto announced = info_base_->announces_.find(hash); announced != info_base_->announces_.end()) {
            publishers.reserve(announced->second.size());
            for (const auto& [source, _] : announced->second) {
                // This node is the publisher, or the subscriber is echoing its own track.
                if (source == node_info_.id || source == subscriber || source == 0) {
                    continue;
                }
                publishers.push_back(source);
            }
        }

        for (const auto publisher : publishers) {
            const auto next = info_base_->GetBestPeerSession(publisher).lock();
            if (!next || next->GetSessionId() == 0 || next->GetSessionId() == from) {
                continue;
            }
            next->SendSubscribeInfo(subscribe_info, false);
        }
    }

    void Engine::ForwardWithdrawnSource(PeerSessionId from, NodeIdValueType source)
    {
        std::vector<SubscribeInfo> withdrawn;
        {
            std::lock_guard lock(info_base_->mutex_);
            for (const auto& [_, by_source] : info_base_->subscribes_) {
                if (const auto it = by_source.find(source); it != by_source.end()) {
                    withdrawn.push_back(it->second);
                }
            }
        }

        for (auto& info : withdrawn) {
            SubscribeInfoReceived(from, info, true, true);
        }
    }

    void Engine::CheckThread(int interval_ms)
    {
        SPDLOG_LOGGER_INFO(LOGGER, "Running peer manager outbound peer connection thread");

        if (interval_ms < 2000)
            interval_ms = 2000;

        auto start = std::chrono::system_clock::now();

        while (not stop_) {
            StopDeferred();
            info_base_->ExpireSubscribeSequences(std::chrono::steady_clock::now());
            SaveSubscribeSequences();
            ExpireChannelSns(std::chrono::steady_clock::now());

            auto check = std::chrono::system_clock::now();

            // Run check only after interval ms
            if (std::chrono::duration_cast<std::chrono::milliseconds>(check - start).count() >= interval_ms) {
                start = std::chrono::system_clock::now();

                std::vector<std::shared_ptr<PeerSession>> reconnect;
                {
                    std::lock_guard lock(mutex_);
                    for (const auto& [_, sess] : client_peer_sessions_) {
                        if (sess && sess->Status() == PeerSession::StatusValue::kDisconnected) {
                            reconnect.push_back(sess);
                        }
                    }
                }

                for (const auto& sess : reconnect) {
                    const auto dial = LockDial(sess);
                    // A restart can dial the session while this thread waits for it.
                    if (!dial.owns_lock() || sess->Status() != PeerSession::StatusValue::kDisconnected) {
                        continue;
                    }
                    SPDLOG_LOGGER_INFO(
                      LOGGER, "Peer {} is down, dialing", PeerAddressText(sess->peer_host_, sess->peer_port_));
                    DialAgain(sess);
                }

                std::vector<PendingDial> pending;
                {
                    std::lock_guard lock(mutex_);
                    pending.swap(pending_dials_);
                }
                for (const auto& dial : pending) {
                    CreatePeerSession(dial.host, dial.port, dial.metric);
                }
            }

            // Sleep shorter so that the loop can be stopped within this time instead of a larger interval
            std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms / 2));
        }
    }

    /*
     * Server transport callbacks
     */
    void Engine::NewPeerConnection(const std::shared_ptr<QuicConnection>& connection)
    {
        const auto conn_id = connection->Id();

        std::shared_ptr<PeerSession> peer_sess;

        {
            std::lock_guard _(mutex_);

            if (server_peer_sessions_.contains(conn_id)) {
                return;
            }

            SPDLOG_LOGGER_INFO(LOGGER, "New server accepted peer, conn_id: {0}", conn_id);

            const auto [ip, port] = connection->PeerAddress();

            peer_sess = std::make_shared<PeerSession>(true, config_, node_info_, ip, port, *this);
            peer_sess->SetConnection(connection);

            server_peer_sessions_.emplace(conn_id, peer_sess);
        }

        peer_sess->Attach(connection);
    }

    std::vector<PeerSnapshot> Engine::Peers()
    {
        std::vector<std::shared_ptr<PeerSession>> sessions;
        {
            std::lock_guard lock(mutex_);
            sessions.reserve(server_peer_sessions_.size() + client_peer_sessions_.size());
            for (const auto& [_, session] : server_peer_sessions_) {
                if (session) {
                    sessions.push_back(session);
                }
            }
            for (const auto& [_, session] : client_peer_sessions_) {
                if (session) {
                    sessions.push_back(session);
                }
            }
        }

        // Count forwarding entries before Snapshot(). RttUs waits on the QUIC thread, which also
        // takes the forwarding lock.
        const auto forwarding = info_base_->ForwardingCountsBySession();

        std::vector<PeerSnapshot> peers;
        peers.reserve(sessions.size());
        for (const auto& session : sessions) {
            auto peer = session->Snapshot();
            if (const auto it = forwarding.find(peer.session_id); it != forwarding.end()) {
                peer.subscribe_tracks = it->second.subscribe_tracks;
                peer.publishes = it->second.publishes;
                peer.active_streams += it->second.active_streams;
            }
            peers.push_back(std::move(peer));
        }
        return peers;
    }

    void Engine::PeerConnectionClosed(uint64_t session_id)
    {
        std::shared_ptr<PeerSession> peer_sess;

        {
            std::lock_guard _(mutex_);

            auto peer_it = server_peer_sessions_.find(session_id);
            if (peer_it == server_peer_sessions_.end()) {
                return;
            }

            peer_sess = std::move(peer_it->second);
            server_peer_sessions_.erase(peer_it);
        }

        const auto host = peer_sess->peer_host_;
        SPDLOG_LOGGER_DEBUG(LOGGER, "Peer conn_id {0} closed", session_id);

        /*
         * Handlers hold only a weak reference to the session (see PeerSession::Handlers()).
         * This callback still owns a shared_ptr, and OnTransportClosed posts another so
         * Drain() runs the destructor after picoquic returns. Dropping peer_sess here does
         * not free the session on this stack. Report the status only when the session has
         * not already seen it, to avoid withdrawing the peer's info twice.
         */
        if (peer_sess->Status() != PeerSession::StatusValue::kDisconnected) {
            SessionChanged(session_id, PeerSession::StatusValue::kDisconnected, peer_sess->remote_node_info_);
        }

        DialAfterInboundLoss(host);
    }

    void Engine::HoldPublish(TrackKey track, HeldPublish publish)
    {
        if (!publish.data) {
            return;
        }
        held_publish_[track].push_back(std::move(publish));
    }

    void Engine::ReplayHeldPublishes(const std::vector<TrackKey>& tracks)
    {
        std::vector<std::pair<TrackKey, HeldPublish>> batch;
        {
            std::lock_guard lock(info_base_->mutex_);
            for (const auto track : tracks) {
                auto it = held_publish_.find(track);
                if (it == held_publish_.end()) {
                    continue;
                }
                for (auto& item : it->second) {
                    batch.emplace_back(track, std::move(item));
                }
                held_publish_.erase(it);
            }
        }

        for (auto& [track, item] : batch) {
            SendData(track,
                     item.priority,
                     item.ttl,
                     item.type,
                     item.group_id,
                     item.subgroup_id,
                     std::move(item.data));
        }
    }

    void Engine::MoveSubscriberToBest(NodeIdValueType node_id)
    {
        std::vector<TrackKey> tracks;
        struct IngressReplay
        {
            PeerSessionId id{ 0 };
            std::vector<PeerSession::PendingData> pending;
        };
        std::vector<IngressReplay> replays;
        {
            std::lock_guard lock(info_base_->mutex_);
            const auto best_weak = info_base_->GetBestPeerSession(node_id);
            const auto best = best_weak.lock();
            if (!best) {
                return;
            }

            for (const auto& [track, by_source] : info_base_->subscribes_) {
                if (by_source.contains(node_id)) {
                    tracks.push_back(track);
                }
            }
            for (const auto& track : tracks) {
                MoveClientTrack(track, node_id, best, best_weak);
            }
            MovePeerEgress(node_id, best, best_weak);

            // An object can arrive before this egress exists, get stashed, and miss the
            // subscribe refresh that would have replayed it. Send those once the egress is live.
            for (const auto& [key, egress] : info_base_->peer_fib_) {
                bool live = false;
                for (const auto& [egress_id, entry] : egress) {
                    if (egress_id != 0 && !entry.drain) {
                        live = true;
                        break;
                    }
                }
                if (!live || key.first == 0) {
                    continue;
                }

                std::shared_ptr<PeerSession> ingress;
                try {
                    ingress = GetPeerSession(key.first);
                } catch (const std::invalid_argument&) {
                    continue;
                }
                auto pending = ingress->TakePending(key.second);
                if (pending.empty()) {
                    continue;
                }
                replays.push_back(IngressReplay{ key.first, std::move(pending) });
            }
        }

        ReplayHeldPublishes(tracks);
        for (auto& replay : replays) {
            for (auto& item : replay.pending) {
                ForwardPeerData(replay.id,
                                item.is_new_stream,
                                item.stream_id,
                                item.header,
                                item.data,
                                item.data_offset,
                                item.flags,
                                0,
                                item.egress_retry);
            }
        }
    }

    bool Engine::OtherSubscriberUses(const std::shared_ptr<PeerSession>& session,
                                     TrackKey track,
                                     NodeIdValueType except_node)
    {
        const auto subs = info_base_->subscribes_.find(track);
        if (subs == info_base_->subscribes_.end() || !session) {
            return false;
        }

        for (const auto& [source_id, _] : subs->second) {
            if (source_id == except_node) {
                continue;
            }
            const auto other = info_base_->GetBestPeerSession(source_id).lock();
            if (other && other->GetSessionId() == session->GetSessionId()) {
                return true;
            }
        }
        return false;
    }

    void Engine::MoveClientTrack(TrackKey track,
                                 NodeIdValueType node_id,
                                 const std::shared_ptr<PeerSession>& best,
                                 const std::weak_ptr<PeerSession>& best_weak)
    {
        const auto sub = info_base_->subscribes_.find(track);
        if (sub == info_base_->subscribes_.end()) {
            return;
        }
        const auto si = sub->second.find(node_id);
        if (si == sub->second.end()) {
            return;
        }

        const auto [sns_id, is_new] = best->AddSubscribeSourceNode(track, node_id, si->second.details.priority);
        auto [fib_it, inserted] = info_base_->client_fib_.try_emplace(
          { track, best->GetSessionId() },
          ForwardingBase::FibEntry{ static_cast<uint64_t>(std::rand()), {}, sns_id, best_weak });
        if (!inserted) {
            fib_it->second.drain = false;
            fib_it->second.out_sns_id = sns_id;
            fib_it->second.peer_session = best_weak;
        }

        std::vector<PeerSessionId> stale;
        for (auto it = info_base_->client_fib_.lower_bound({ track, 0 });
             it != info_base_->client_fib_.end() && it->first.first == track;
             ++it) {
            if (it->first.second != best->GetSessionId()) {
                stale.push_back(it->first.second);
            }
        }

        if (is_new || !stale.empty()) {
            SPDLOG_LOGGER_INFO(LOGGER,
                               "Subscriber {} track {} new streams use peer session {} (previous sessions: {})",
                               NodeId().Value(node_id),
                               track.fullname_hash,
                               best->GetSessionId(),
                               stale.size());
        }

        for (const auto session_id : stale) {
            RetireClientEgress(track, session_id, node_id);
        }
    }

    void Engine::RetireClientEgress(TrackKey track, PeerSessionId session_id, NodeIdValueType moved_node)
    {
        auto it = info_base_->client_fib_.find({ track, session_id });
        if (it == info_base_->client_fib_.end()) {
            return;
        }

        auto session = it->second.peer_session.lock();
        if (!session) {
            if (it->second.streams.empty()) {
                info_base_->client_fib_.erase(it);
            } else {
                it->second.drain = true;
            }
            return;
        }

        if (OtherSubscriberUses(session, track, moved_node)) {
            session->RemoveSubscribeSourceNode(track, moved_node);
            return;
        }

        if (it->second.Idle()) {
            const auto nodes = session->SubscribeSourceNodes(track);
            info_base_->client_fib_.erase(it);
            for (const auto node : nodes) {
                session->RemoveSubscribeSourceNode(track, node);
            }
            return;
        }

        it->second.drain = true;
        SPDLOG_LOGGER_INFO(LOGGER,
                           "Keeping {} open stream(s) for track {} on peer session {} until they end",
                           it->second.streams.size(),
                           track.fullname_hash,
                           session_id);
    }

    void Engine::MovePeerEgress(NodeIdValueType node_id,
                                const std::shared_ptr<PeerSession>& best,
                                const std::weak_ptr<PeerSession>& best_weak)
    {
        std::vector<std::pair<PeerSessionId, SubscribeNodeSetId>> ingresses;
        ingresses.reserve(info_base_->peer_fib_.size());
        for (const auto& [key, _] : info_base_->peer_fib_) {
            ingresses.push_back(key);
        }

        for (const auto& ingress : ingresses) {
            auto fib = info_base_->peer_fib_.find(ingress);
            if (fib == info_base_->peer_fib_.end() || best->GetSessionId() == ingress.first) {
                continue;
            }

            bool reaches{ false };
            uint8_t priority = 1;
            for (const auto& [_, entry] : fib->second) {
                const auto sess = entry.peer_session.lock();
                if (!sess) {
                    continue;
                }
                const auto sns = sess->FindPeerSns(ingress.first, ingress.second);
                if (sns && sns->nodes.contains(node_id)) {
                    reaches = true;
                    priority = sns->priority;
                    break;
                }
            }
            if (!reaches) {
                continue;
            }

            const auto [out_sns, _] = best->AddPeerSnsSourceNode(ingress.first, ingress.second, node_id, priority);
            auto egress_it = fib->second.find(best->GetSessionId());
            if (egress_it == fib->second.end()) {
                fib->second.emplace(
                  best->GetSessionId(),
                  ForwardingBase::FibEntry{ static_cast<uint64_t>(std::rand()), {}, out_sns, best_weak });
            } else {
                egress_it->second.out_sns_id = out_sns;
                egress_it->second.peer_session = best_weak;
                egress_it->second.drain = false;
            }

            std::vector<PeerSessionId> stale;
            for (const auto& [egress_id, entry] : fib->second) {
                if (egress_id == best->GetSessionId() || egress_id == 0) {
                    continue;
                }
                const auto sess = entry.peer_session.lock();
                if (!sess) {
                    continue;
                }
                const auto sns = sess->FindPeerSns(ingress.first, ingress.second);
                if (sns && sns->nodes.contains(node_id)) {
                    stale.push_back(egress_id);
                }
            }

            for (const auto egress_id : stale) {
                auto stale_it = fib->second.find(egress_id);
                if (stale_it == fib->second.end()) {
                    continue;
                }
                auto sess = stale_it->second.peer_session.lock();
                if (!sess) {
                    if (stale_it->second.streams.empty()) {
                        fib->second.erase(stale_it);
                    } else {
                        stale_it->second.drain = true;
                    }
                    continue;
                }

                bool others{ false };
                if (const auto sns = sess->FindPeerSns(ingress.first, ingress.second)) {
                    for (const auto other : sns->nodes) {
                        if (other == node_id) {
                            continue;
                        }
                        const auto other_best = info_base_->GetBestPeerSession(other).lock();
                        if (other_best && other_best->GetSessionId() == egress_id) {
                            others = true;
                            break;
                        }
                    }
                }

                if (others) {
                    sess->RemovePeerSnsSourceNode(ingress.first, ingress.second, node_id);
                    continue;
                }

                if (stale_it->second.Idle()) {
                    sess->RemovePeerSnsSourceNode(ingress.first, ingress.second, 0);
                    fib->second.erase(stale_it);
                } else {
                    stale_it->second.drain = true;
                }
            }
        }
    }

    void Engine::ReleaseDrainedClient(TrackKey track, PeerSessionId session_id)
    {
        auto it = info_base_->client_fib_.find({ track, session_id });
        if (it == info_base_->client_fib_.end() || !it->second.drain || !it->second.Idle()) {
            return;
        }

        auto session = it->second.peer_session.lock();
        std::vector<NodeIdValueType> nodes;
        if (session) {
            nodes = session->SubscribeSourceNodes(track);
        }
        info_base_->client_fib_.erase(it);
        for (const auto node : nodes) {
            session->RemoveSubscribeSourceNode(track, node);
        }
    }

    void Engine::ReleaseDrainedPeerEgress(PeerSessionId ingress_id, SubscribeNodeSetId sns, PeerSessionId egress_id)
    {
        auto fib = info_base_->peer_fib_.find({ ingress_id, sns });
        if (fib == info_base_->peer_fib_.end()) {
            return;
        }
        auto it = fib->second.find(egress_id);
        if (it == fib->second.end() || !it->second.drain || !it->second.Idle()) {
            return;
        }
        if (const auto out = it->second.peer_session.lock()) {
            out->RemovePeerSnsSourceNode(ingress_id, sns, 0);
        }
        fib->second.erase(it);
        if (fib->second.empty()) {
            info_base_->peer_fib_.erase(fib);
        }
    }

    void Engine::SnsUnused(PeerSessionId peer_session_id, SubscribeNodeSetId sns)
    {
        std::lock_guard engine_lock(mutex_);
        std::lock_guard ib_lock(info_base_->mutex_);
        if (info_base_->withdrawn_sns_.erase({ peer_session_id, sns }) != 0) {
            DropIngressSns(peer_session_id, sns);
        }
    }

    void Engine::DropIngressSns(PeerSessionId ingress_id, SubscribeNodeSetId sns)
    {
        const auto fib = info_base_->peer_fib_.find({ ingress_id, sns });
        if (fib == info_base_->peer_fib_.end()) {
            return;
        }
        for (auto& [_, entry] : fib->second) {
            CloseFibStreams(entry);
            if (const auto out = entry.peer_session.lock()) {
                out->RemovePeerSnsSourceNode(ingress_id, sns, 0);
            }
        }
        info_base_->peer_fib_.erase(fib);
    }

    void Engine::CloseFibStreams(ForwardingBase::FibEntry& entry)
    {
        const auto peer_sess = entry.peer_session.lock();
        if (peer_sess != nullptr) {
            for (const auto& [_, out_stream] : entry.streams) {
                peer_sess->FinishStream(out_stream);
            }
        }

        entry.streams.clear();
        for (auto& [_, open] : entry.opening) {
            open.close = true;
        }
    }

    void Engine::ClosePurgedStreams(const ForwardingBase::SessionPurge& purged)
    {
        if (purged.streams.empty()) {
            return;
        }
        auto* delegate = LoadDelegate();
        if (delegate == nullptr) {
            return;
        }

        // The QUIC connection is already gone, so these streams will not finish or reset on their own.
        for (const auto& stream : purged.streams) {
            if (stream.channel) {
                delegate->OnPeerChannelClosed(stream.source_node_id, stream.local_stream_id, true);
                continue;
            }
            delegate->OnPeerStreamClosed(stream.track.scope_id, stream.track.fullname_hash, stream.local_stream_id, true);
        }
    }

    void Engine::CloseStream(PeerSessionId peer_session_id,
                             SubscribeNodeSetId sns,
                             uint64_t stream_id,
                             StreamClose flag,
                             bool channel)
    {
        // Engine mutex first, then the forwarding tables. SnsReceived uses that same order.
        std::unique_lock engine_lock(mutex_);
        std::unique_lock ib_lock(info_base_->mutex_);

        // A purge of this session must not close the stream again after this callback.
        const auto delivered = info_base_->ForgetLocalStream(peer_session_id, stream_id);

        if (channel) {
            std::erase_if(info_base_->channel_hops_, [&](const auto& hop) {
                return hop.second.ingress_id == peer_session_id && hop.second.ingress_stream_id == stream_id;
            });
        }

        // Close all egress peer streams related to the ingress stream close
        auto it = info_base_->peer_fib_.find({ peer_session_id, sns });
        std::vector<PeerSessionId> finished_drains;
        if (it != info_base_->peer_fib_.end()) {
            for (auto& [out_peer_sess_id, entry] : it->second) {
                if (out_peer_sess_id == 0) {
                    continue;
                }
                const auto stream_key = IngressStreamKey(stream_id);
                auto stream_it = entry.streams.find(stream_key);
                if (stream_it != entry.streams.end()) {
                    if (auto out_peer_sess = entry.peer_session.lock()) {
                        out_peer_sess->CloseStream(stream_it->second, flag);
                        entry.streams.erase(stream_it);
                        entry.opening.erase(stream_key);
                        if (entry.drain && entry.Idle()) {
                            finished_drains.push_back(out_peer_sess_id);
                        }
                    }
                } else {
                    entry.DeferClose(stream_key, flag == StreamClose::kReset);
                }
            }
        }

        for (const auto egress_id : finished_drains) {
            ReleaseDrainedPeerEgress(peer_session_id, sns, egress_id);
        }

        // After the table walk and the locks, so a callback into the peer manager is safe.
        ib_lock.unlock();
        engine_lock.unlock();
        if (auto* delegate = LoadDelegate(); delegate != nullptr && delivered && delivered->channel) {
            delegate->OnPeerChannelClosed(
              delivered->source_node_id, delivered->local_stream_id, flag != StreamClose::kFin);
        } else if (delegate != nullptr && delivered) {
            delegate->OnPeerStreamClosed(delivered->track.scope_id,
                                         delivered->track.fullname_hash,
                                         delivered->local_stream_id,
                                         flag == StreamClose::kReset);
        }
    }

    namespace {
        std::string StripHostBrackets(std::string host)
        {
            if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
                host = host.substr(1, host.size() - 2);
            }
            return host;
        }

        std::set<std::string> HostNames(const std::string& host)
        {
            std::set<std::string> names;
            const auto bare = StripHostBrackets(host);
            if (!bare.empty()) {
                names.insert(bare);
            }

            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            addrinfo* result = nullptr;
            if (getaddrinfo(bare.c_str(), nullptr, &hints, &result) != 0) {
                return names;
            }

            for (auto* info = result; info != nullptr; info = info->ai_next) {
                char text[INET6_ADDRSTRLEN] = {};
                if (info->ai_family == AF_INET) {
                    const auto* address = reinterpret_cast<sockaddr_in*>(info->ai_addr);
                    inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text));
                } else if (info->ai_family == AF_INET6) {
                    const auto* address = reinterpret_cast<sockaddr_in6*>(info->ai_addr);
                    inet_ntop(AF_INET6, &address->sin6_addr, text, sizeof(text));
                }
                if (text[0] != '\0') {
                    names.insert(text);
                }
            }
            freeaddrinfo(result);
            return names;
        }

        bool HostsMatch(const std::string& left, const std::string& right)
        {
            if (left == right) {
                return true;
            }
            const auto names = HostNames(left);
            const auto other = HostNames(right);
            for (const auto& name : names) {
                if (other.contains(name)) {
                    return true;
                }
            }
            return false;
        }
    } // namespace

    std::string Engine::PeerAddressText(const std::string& host, std::uint16_t port)
    {
        if (host.find(':') != std::string::npos) {
            return "[" + host + "]:" + std::to_string(port);
        }
        return host + ":" + std::to_string(port);
    }

    std::vector<Engine::LocatedPeer> Engine::LocatePeers(const std::string& host, std::uint16_t port)
    {
        struct Candidate
        {
            std::shared_ptr<PeerSession> session;
            PeerSessionId key{ 0 };
            bool inbound{ false };
            std::string host;
            std::uint16_t port{ 0 };
        };

        std::vector<Candidate> candidates;
        {
            std::lock_guard lock(mutex_);
            candidates.reserve(server_peer_sessions_.size() + client_peer_sessions_.size());
            for (const auto& [key, session] : server_peer_sessions_) {
                if (session) {
                    candidates.push_back(Candidate{ session, key, true, session->peer_host_, session->peer_port_ });
                }
            }
            for (const auto& [key, session] : client_peer_sessions_) {
                if (session) {
                    candidates.push_back(Candidate{ session, key, false, session->peer_host_, session->peer_port_ });
                }
            }
        }

        const auto wanted = HostNames(host);
        std::vector<LocatedPeer> found;
        for (const auto& candidate : candidates) {
            const auto have = HostNames(candidate.host);
            bool same_host = wanted.contains(candidate.host) || have.contains(host);
            if (!same_host) {
                for (const auto& name : wanted) {
                    if (have.contains(name)) {
                        same_host = true;
                        break;
                    }
                }
            }
            if (!same_host) {
                continue;
            }

            LocatedPeer peer;
            peer.session = candidate.session;
            peer.key = candidate.key;
            peer.inbound = candidate.inbound;
            peer.exact = candidate.port == port;
            found.push_back(std::move(peer));
        }
        return found;
    }

    std::vector<Engine::LocatedPeer> Engine::AdminTargets(const std::string& host, std::uint16_t port)
    {
        auto found = LocatePeers(host, port);
        const bool any_exact =
          std::any_of(found.begin(), found.end(), [](const LocatedPeer& peer) { return peer.exact; });
        std::erase_if(
          found, [&](const LocatedPeer& peer) { return !peer.session || (any_exact ? !peer.exact : !peer.inbound); });
        return found;
    }

    void Engine::RetireSession(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key, bool erase)
    {
        const auto status = session->Status();
        const auto remote = session->remote_node_info_;
        const bool inbound = session->Inbound();

        session->Disconnect();
        session->MarkDisconnected();

        if (status != PeerSession::StatusValue::kDisconnected && map_key != 0) {
            SessionChanged(map_key, PeerSession::StatusValue::kDisconnected, remote);
        } else if (map_key != 0) {
            // The transport already reported the close. That report can run after the QUIC
            // connection is cleared, so its session id is 0 and it cannot retarget subscribers.
            // Purge the real id here, then point the remaining nodes at the path that is left.
            std::set<NodeIdValueType> was_best;
            {
                std::lock_guard lock(info_base_->mutex_);
                for (const auto& [node_id, weak] : info_base_->nodes_best_) {
                    if (const auto best = weak.lock(); best && best == session) {
                        was_best.insert(node_id);
                    }
                }
            }
            info_base_->DetachAnnounceSession(map_key);
            const auto purged = info_base_->PurgePeerSessionInfo(map_key);
            ClosePurgedStreams(purged);
            CloseSessionChannels(map_key, session, purged);
            for (const auto source : purged.gone) {
                ForwardWithdrawnSource(map_key, source);
            }
            for (const auto node_id : was_best) {
                if (node_id == node_info_.id || node_id == 0) {
                    continue;
                }
                if (std::find(purged.gone.begin(), purged.gone.end(), node_id) != purged.gone.end()) {
                    continue;
                }
                MoveSubscriberToBest(node_id);
            }
        }

        session->ClearLocalState();

        {
            std::lock_guard lock(mutex_);
            for (const auto& [_, other] : client_peer_sessions_) {
                if (other && other != session) {
                    other->ForgetIngress(map_key);
                }
            }
            for (const auto& [_, other] : server_peer_sessions_) {
                if (other && other != session) {
                    other->ForgetIngress(map_key);
                }
            }

            if (erase) {
                auto& table = inbound ? server_peer_sessions_ : client_peer_sessions_;
                std::erase_if(table, [&](const auto& entry) { return entry.second == session; });
            }
        }

        if (erase) {
            // The check thread can dial again before the erase.
            session->Disconnect();
        }
    }

    void Engine::StopLater(std::shared_ptr<QuicConnection> connection)
    {
        std::lock_guard lock(stop_later_mutex_);
        stop_later_.push_back(std::move(connection));
    }

    void Engine::StopDeferred()
    {
        std::vector<std::shared_ptr<QuicConnection>> stopping;
        {
            std::lock_guard lock(stop_later_mutex_);
            stopping.swap(stop_later_);
        }
        for (const auto& connection : stopping) {
            connection->StopEndpoint();
        }
    }

    PeerSessionId Engine::MapKey(const std::shared_ptr<PeerSession>& session)
    {
        std::lock_guard lock(mutex_);
        auto& table = session->Inbound() ? server_peer_sessions_ : client_peer_sessions_;
        for (const auto& [key, entry] : table) {
            if (entry == session) {
                return key;
            }
        }
        return 0;
    }

    std::unique_lock<std::mutex> Engine::LockDial(const std::shared_ptr<PeerSession>& session)
    {
        // The holder can be closing the session's connection, which waits on that connection's loop.
        if (session->OnLoopThread()) {
            return std::unique_lock(session->DialMutex(), std::try_to_lock);
        }
        return std::unique_lock(session->DialMutex());
    }

    void Engine::ReconnectDialed(const std::shared_ptr<PeerSession>& session, PeerSessionId map_key)
    {
        RetireSession(session, map_key, false);
        DialAgain(session);
    }

    void Engine::DialAgain(const std::shared_ptr<PeerSession>& session)
    {
        session->Connect();

        bool found{ false };
        {
            std::lock_guard lock(mutex_);
            // Another thread can change the session's key during the dial.
            const auto it = std::find_if(client_peer_sessions_.begin(),
                                         client_peer_sessions_.end(),
                                         [&](const auto& entry) { return entry.second == session; });
            if (it != client_peer_sessions_.end()) {
                found = true;
                // The id is 0 when the dial failed. The session keeps its key until a dial succeeds.
                if (const auto new_id = session->GetSessionId(); new_id != 0) {
                    client_peer_sessions_.erase(it);
                    client_peer_sessions_.emplace(new_id, session);
                }
            }
        }

        if (!found) {
            // The peer was removed during the dial.
            session->Disconnect();
            return;
        }

        session->Begin();
    }

    void Engine::DialAfterInboundLoss(const std::string& remote_host)
    {
        std::vector<std::pair<std::pair<std::string, std::uint16_t>, std::optional<std::uint64_t>>> redial;
        std::vector<std::pair<std::string, std::uint16_t>> dialed;
        {
            std::lock_guard lock(mutex_);
            redial.reserve(inbound_redial_.size());
            for (const auto& entry : inbound_redial_) {
                redial.push_back(entry);
            }
            dialed.reserve(client_peer_sessions_.size());
            for (const auto& [_, session] : client_peer_sessions_) {
                if (session) {
                    dialed.emplace_back(session->peer_host_, session->peer_port_);
                }
            }
        }

        std::vector<std::pair<std::string, std::uint16_t>> drop;
        std::vector<PendingDial> dial;
        for (const auto& [endpoint, metric] : redial) {
            if (!HostsMatch(endpoint.first, remote_host)) {
                continue;
            }
            bool already_dialed{ false };
            for (const auto& existing : dialed) {
                if (existing.second == endpoint.second && HostsMatch(existing.first, endpoint.first)) {
                    already_dialed = true;
                    break;
                }
            }
            drop.push_back(endpoint);
            if (!already_dialed) {
                dial.push_back(PendingDial{ endpoint.first, endpoint.second, metric });
            }
        }

        if (!drop.empty()) {
            std::lock_guard lock(mutex_);
            for (const auto& item : drop) {
                inbound_redial_.erase(item);
            }
        }

        if (dial.empty()) {
            return;
        }

        std::lock_guard lock(mutex_);
        for (const auto& item : dial) {
            SPDLOG_LOGGER_INFO(
              LOGGER, "Dialing peer {} after the inbound session closed", PeerAddressText(item.host, item.port));
            pending_dials_.push_back(item);
        }
    }

    void Engine::EraseRedial(const std::string& host, std::uint16_t port)
    {
        std::vector<std::pair<std::string, std::uint16_t>> redial;
        {
            std::lock_guard lock(mutex_);
            redial.reserve(inbound_redial_.size());
            for (const auto& [endpoint, _] : inbound_redial_) {
                redial.push_back(endpoint);
            }
        }

        std::vector<std::pair<std::string, std::uint16_t>> drop;
        for (const auto& item : redial) {
            if (item.second == port && HostsMatch(item.first, host)) {
                drop.push_back(item);
            }
        }
        if (drop.empty()) {
            return;
        }

        std::lock_guard lock(mutex_);
        for (const auto& item : drop) {
            inbound_redial_.erase(item);
        }
    }

    PeerAdminResult Engine::AddPeer(const std::string& host, std::uint16_t port, std::optional<std::uint64_t> metric)
    {
        const auto address = StripHostBrackets(host);
        PeerAdminResult result;
        result.host = address;
        result.port = port;
        result.metric = metric;

        const auto found = LocatePeers(address, port);
        bool dialed{ false };
        bool accepted{ false };
        for (const auto& peer : found) {
            if (!peer.inbound && peer.exact) {
                dialed = true;
            }
            if (peer.inbound) {
                accepted = true;
            }
        }

        const auto text = PeerAddressText(address, port);
        if (dialed) {
            result.message = "duplicate peer " + text;
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }

        if (accepted) {
            if (metric.has_value()) {
                for (const auto& peer : found) {
                    if (peer.inbound && peer.session) {
                        UpdateSessionMetric(peer.session, *metric);
                    }
                }
            }
            {
                std::lock_guard lock(mutex_);
                const auto [it, inserted] = inbound_redial_.try_emplace({ address, port }, std::nullopt);
                (void)inserted;
                if (metric.has_value()) {
                    it->second = metric;
                }
            }
            result.ok = true;
            result.action = "added";
            result.message = "Added peer " + text + " but it is already accepted as inbound";
            SPDLOG_LOGGER_INFO(LOGGER, "{}", result.message);
            return result;
        }

        if (!CreatePeerSession(address, port, metric)) {
            result.message = "duplicate peer " + text;
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }

        result.ok = true;
        result.action = "added";
        result.message = "Added peer " + text;
        SPDLOG_LOGGER_INFO(LOGGER, "{}", result.message);
        return result;
    }

    PeerAdminResult Engine::SetPeerMetric(const std::string& host, std::uint16_t port, std::uint64_t metric)
    {
        const auto address = StripHostBrackets(host);
        PeerAdminResult result;
        result.host = address;
        result.port = port;
        result.metric = metric;
        const auto text = PeerAddressText(address, port);

        std::vector<std::shared_ptr<PeerSession>> targets;
        for (const auto& peer : AdminTargets(address, port)) {
            targets.push_back(peer.session);
        }

        bool remembered{ false };
        {
            std::lock_guard lock(mutex_);
            const auto it = inbound_redial_.find({ address, port });
            if (it != inbound_redial_.end()) {
                it->second = metric;
                remembered = true;
            }
        }

        if (targets.empty() && !remembered) {
            result.message = "peer " + text + " does not exist";
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }

        for (const auto& session : targets) {
            UpdateSessionMetric(session, metric);
        }

        result.ok = true;
        result.action = "metric";
        result.message = "Set peer " + text + " metric to " + std::to_string(metric);
        SPDLOG_LOGGER_INFO(LOGGER, "{}", result.message);
        return result;
    }

    PeerAdminResult Engine::RemovePeer(const std::string& host, std::uint16_t port)
    {
        const auto address = StripHostBrackets(host);
        PeerAdminResult result;
        result.host = address;
        result.port = port;
        const auto text = PeerAddressText(address, port);

        const auto targets = AdminTargets(address, port);
        if (targets.empty()) {
            result.message = "peer " + text + " does not exist";
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }

        bool busy{ false };
        for (const auto& peer : targets) {
            const auto dial = LockDial(peer.session);
            if (!dial.owns_lock()) {
                busy = true;
                continue;
            }
            if (const auto key = MapKey(peer.session); key != 0) {
                RetireSession(peer.session, key, true);
            }
        }
        if (busy) {
            result.message = "peer " + text + " is being restarted or removed by another call";
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }
        EraseRedial(address, port);

        result.ok = true;
        result.action = "removed";
        result.message = "Removed peer " + text;
        SPDLOG_LOGGER_INFO(LOGGER, "{}", result.message);
        return result;
    }

    PeerAdminResult Engine::RestartPeer(const std::string& host, std::uint16_t port)
    {
        const auto address = StripHostBrackets(host);
        PeerAdminResult result;
        result.host = address;
        result.port = port;
        const auto text = PeerAddressText(address, port);

        const auto targets = AdminTargets(address, port);
        if (targets.empty()) {
            result.message = "peer " + text + " does not exist";
            SPDLOG_LOGGER_WARN(LOGGER, "{}", result.message);
            return result;
        }

        std::string message;
        auto append = [&](const std::string& line) {
            if (!message.empty()) {
                message += ". ";
            }
            message += line;
            SPDLOG_LOGGER_INFO(LOGGER, "{}", line);
        };

        for (const auto& peer : targets) {
            const auto dial = LockDial(peer.session);
            if (!dial.owns_lock()) {
                append("Peer " + text + " is being restarted or removed by another call");
                continue;
            }
            const auto key = MapKey(peer.session);
            if (key == 0) {
                append("Peer " + text + " was removed by another call");
                continue;
            }

            const bool connected = peer.session->Status() == PeerSession::StatusValue::kConnected;
            if (!connected) {
                append("Peer " + text + " is not connected");
            }

            if (peer.inbound) {
                const auto remote_host = peer.session->peer_host_;
                RetireSession(peer.session, key, true);
                append("Disconnected peer " + text + " because it was accepted as inbound");
                DialAfterInboundLoss(remote_host);
            } else {
                ReconnectDialed(peer.session, key);
                append("Restarted peer " + text);
            }
        }

        result.ok = true;
        result.action = "restarted";
        result.message = std::move(message);
        return result;
    }

} // namespace moq::fabric
