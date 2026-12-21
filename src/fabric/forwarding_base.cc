// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include "forwarding_base.h"
#include "name.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <utility>

namespace moq::fabric {
    namespace {
        bool SameAdvertisement(const NodeInfo& left, const NodeInfo& right)
        {
            if (left.metric != right.metric || left.type != right.type || left.contact != right.contact ||
                left.longitude != right.longitude || left.latitude != right.latitude ||
                left.path.size() != right.path.size()) {
                return false;
            }

            for (std::size_t i = 0; i < left.path.size(); ++i) {
                if (left.path[i].id != right.path[i].id || left.path[i].srtt_us != right.path[i].srtt_us ||
                    left.path[i].metric != right.path[i].metric) {
                    return false;
                }
            }
            return true;
        }

        /// Received path sum, plus the extra cost of egressing on a session whose metric is above the node metric.
        uint64_t SelectionCost(const NodeInfo& info, const std::shared_ptr<PeerSession>& session)
        {
            auto cost = info.SumMetric();
            if (!session) {
                return cost;
            }
            const auto advertised = session->AdvertisedMetric();
            const auto base = session->node_info_.metric;
            if (advertised > base) {
                cost += advertised - base;
            }
            return cost;
        }

        /// Distance 1..32767 through a 16-bit ring. Zero is newer than 65535.
        bool SequenceIsNewer(std::uint16_t received, std::uint16_t stored)
        {
            const auto distance = static_cast<std::uint16_t>(received - stored);
            return distance >= 1 && distance <= 32767;
        }

        uint8_t AnnounceKind(const AnnounceInfo& announce_info)
        {
            return (announce_info.details.flags & 1) != 0 ? static_cast<uint8_t>(0x1) : static_cast<uint8_t>(0x2);
        }
    } // namespace

    ForwardingBase::NodeAddResult ForwardingBase::AddNode(std::shared_ptr<PeerSession> peer_session,
                                                          const NodeInfo& node_info)
    {
        std::lock_guard _(mutex_);

        NodeInfo previous;
        bool had_previous{ false };
        auto it = nodes_.find({ node_info.id, peer_session->GetSessionId() });
        if (it == nodes_.end()) {
            // New node entry
            nodes_.try_emplace({ node_info.id, peer_session->GetSessionId() }, NodeItem{ peer_session, node_info });
        } else {
            had_previous = true;
            previous = it->second.node_info;
            it->second = { peer_session, node_info };
        }

        nodes_by_peer_session_[peer_session->GetSessionId()].emplace(node_info.id);

        NodeAddResult result;
        result.best_changed = SelectBestNode(node_info.id);

        const auto best = nodes_best_.find(node_info.id);
        if (best != nodes_best_.end()) {
            if (const auto session = best->second.lock(); session && session == peer_session) {
                result.best_info_changed = !had_previous || !SameAdvertisement(previous, node_info);
            }
        }
        NoteSourceReachableUnlocked(node_info.id);
        return result;
    }

    bool ForwardingBase::RemoveNode(PeerSessionId peer_session_id, NodeIdValueType node_id)
    {
        std::lock_guard _(mutex_);

        auto ids_it = nodes_by_peer_session_.find(peer_session_id);
        if (ids_it != nodes_by_peer_session_.end()) {
            ids_it->second.erase(node_id);

            if (ids_it->second.empty()) {
                nodes_by_peer_session_.erase(ids_it);
            }
        }

        nodes_.erase({ node_id, peer_session_id });

        if (nodes_best_.erase(node_id) > 0) {
            SelectBestNode(node_id);
            // TODO(tievens): Update subscribes and announces based on best change
        }

        bool still_reachable{ false };
        for (const auto& entry : nodes_) {
            if (entry.first.first == node_id) {
                still_reachable = true;
                break;
            }
        }
        if (!still_reachable) {
            NoteSourceUnreachableUnlocked(node_id, std::chrono::steady_clock::now());
        }
        return still_reachable;
    }

    ForwardingBase::SessionPurge ForwardingBase::PurgePeerSessionInfo(PeerSessionId peer_session_id)
    {
        SessionPurge result;
        std::lock_guard _(mutex_);

        auto ids_it = nodes_by_peer_session_.find(peer_session_id);
        if (ids_it != nodes_by_peer_session_.end()) {
            for (const auto& node_id : ids_it->second) {
                NodeInfo withdrawn;
                bool have_info{ false };
                if (const auto node_it = nodes_.find({ node_id, peer_session_id }); node_it != nodes_.end()) {
                    withdrawn = node_it->second.node_info;
                    have_info = true;
                }

                nodes_.erase({ node_id, peer_session_id });

                if (nodes_best_.erase(node_id) > 0) {
                    SelectBestNode(node_id);
                }

                bool still_reachable{ false };
                for (const auto& entry : nodes_) {
                    if (entry.first.first == node_id) {
                        still_reachable = true;
                        break;
                    }
                }
                if (!still_reachable) {
                    result.gone.push_back(node_id);
                    if (have_info) {
                        result.nodes.push_back(std::move(withdrawn));
                    }
                    NoteSourceUnreachableUnlocked(node_id, std::chrono::steady_clock::now());
                }
            }

            nodes_by_peer_session_.erase(ids_it);
        }

        for (auto it = client_fib_.begin(); it != client_fib_.end();) {
            if (it->first.second == peer_session_id) {
                it = client_fib_.erase(it);
            } else {
                ++it;
            }
        }

        for (auto it = peer_fib_.begin(); it != peer_fib_.end();) {
            auto& egress = it->second;
            if (it->first.first == peer_session_id) {
                it = peer_fib_.erase(it);
                continue;
            }

            for (auto egress_it = egress.begin(); egress_it != egress.end();) {
                if (egress_it->first == peer_session_id) {
                    egress_it = egress.erase(egress_it);
                } else {
                    ++egress_it;
                }
            }

            if (egress.empty()) {
                it = peer_fib_.erase(it);
            } else {
                ++it;
            }
        }

        std::erase_if(withdrawn_sns_, [&](const auto& key) { return key.first == peer_session_id; });

        if (auto streams = local_streams_.find(peer_session_id); streams != local_streams_.end()) {
            result.streams.reserve(streams->second.size());
            for (const auto& [_, stream] : streams->second) {
                result.streams.push_back(stream);
            }
            local_streams_.erase(streams);
        }

        for (auto it = channel_hops_.begin(); it != channel_hops_.end();) {
            if (it->second.ingress_id == peer_session_id || it->second.egress_id == peer_session_id) {
                result.channel_hops.push_back(it->second);
                it = channel_hops_.erase(it);
            } else {
                ++it;
            }
        }

        return result;
    }

    std::uint64_t ForwardingBase::NextLocalStreamId()
    {
        std::lock_guard _(mutex_);
        return next_local_stream_id_++;
    }

    bool ForwardingBase::NoteLocalStream(PeerSessionId session_id,
                                         std::uint64_t stream_id,
                                         TrackKey track,
                                         std::uint64_t local_stream_id)
    {
        return NoteLocalStream(session_id, stream_id, DeliveredStream{ track, local_stream_id });
    }

    void ForwardingBase::BeginChannelDelivery(std::uint64_t local_stream_id)
    {
        std::lock_guard _(mutex_);
        delivering_channels_[local_stream_id] = false;
    }

    bool ForwardingBase::CloseDeliveringChannel(std::uint64_t local_stream_id)
    {
        std::lock_guard _(mutex_);
        const auto it = delivering_channels_.find(local_stream_id);
        if (it == delivering_channels_.end() || it->second) {
            return false;
        }
        it->second = true;
        return true;
    }

    ForwardingBase::ChannelNote ForwardingBase::NoteLocalChannel(PeerSessionId session_id,
                                                                 std::uint64_t stream_id,
                                                                 const DeliveredStream& stream)
    {
        std::lock_guard _(mutex_);
        const auto it = delivering_channels_.find(stream.local_stream_id);
        const bool closed = it != delivering_channels_.end() && it->second;
        if (it != delivering_channels_.end()) {
            delivering_channels_.erase(it);
        }
        if (closed) {
            return ChannelNote::kClosed;
        }
        return NoteLocalStream(session_id, stream_id, stream) ? ChannelNote::kRecorded : ChannelNote::kSessionGone;
    }

    std::optional<std::pair<PeerSessionId, std::uint64_t>> ForwardingBase::ForgetLocalChannel(
      std::uint64_t local_stream_id)
    {
        std::lock_guard _(mutex_);
        for (auto session_it = local_streams_.begin(); session_it != local_streams_.end(); ++session_it) {
            auto& streams = session_it->second;
            for (auto it = streams.begin(); it != streams.end(); ++it) {
                if (!it->second.channel || it->second.local_stream_id != local_stream_id) {
                    continue;
                }
                const std::pair<PeerSessionId, std::uint64_t> found{ session_it->first, it->first };
                streams.erase(it);
                if (streams.empty()) {
                    local_streams_.erase(session_it);
                }
                return found;
            }
        }
        return std::nullopt;
    }

    bool ForwardingBase::NoteLocalStream(PeerSessionId session_id,
                                         std::uint64_t stream_id,
                                         const DeliveredStream& stream)
    {
        std::lock_guard _(mutex_);

        // Purged sessions have no ingress entries. Recording the stream now would keep it past the
        // only chance to tell the subscriber, so the caller closes it immediately.
        bool live{ false };
        for (const auto& [key, _] : peer_fib_) {
            if (key.first == session_id) {
                live = true;
                break;
            }
        }
        if (!live) {
            return false;
        }

        local_streams_[session_id][stream_id] = stream;
        return true;
    }

    std::optional<std::uint64_t> ForwardingBase::LocalStreamId(PeerSessionId session_id,
                                                               std::uint64_t stream_id) const
    {
        std::lock_guard _(mutex_);
        const auto streams = local_streams_.find(session_id);
        if (streams == local_streams_.end()) {
            return std::nullopt;
        }
        const auto it = streams->second.find(stream_id);
        if (it == streams->second.end()) {
            return std::nullopt;
        }
        return it->second.local_stream_id;
    }

    std::optional<ForwardingBase::DeliveredStream> ForwardingBase::ForgetLocalStream(PeerSessionId session_id,
                                                                                     std::uint64_t stream_id)
    {
        std::lock_guard _(mutex_);
        auto streams = local_streams_.find(session_id);
        if (streams == local_streams_.end()) {
            return std::nullopt;
        }
        const auto it = streams->second.find(stream_id);
        if (it == streams->second.end()) {
            return std::nullopt;
        }
        const auto stream = it->second;
        streams->second.erase(it);
        if (streams->second.empty()) {
            local_streams_.erase(streams);
        }
        return stream;
    }

    bool ForwardingBase::HasSubscribers(const SubscribeInfo& subscribe_info)
    {
        auto it = subscribes_.find(subscribe_info.track.Key());
        if (it != subscribes_.end()) {
            for (const auto& si : it->second) {
                if (si.second.track.source_node_id != subscribe_info.track.source_node_id) {
                    return true;
                }
            }
        }

        return false;
    }

    bool ForwardingBase::AddSubscribe(const SubscribeInfo& subscribe_info)
    {
        std::lock_guard _(mutex_);
        ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::now());

        const auto hash = subscribe_info.track.Key();
        const auto source = subscribe_info.track.source_node_id;
        const auto incoming_epoch = subscribe_info.details.epoch;
        const auto incoming = subscribe_info.details.seq;
        const auto key = std::make_pair(hash, source);

        SubscribeInfo* existing = nullptr;
        if (const auto track = subscribes_.find(hash); track != subscribes_.end()) {
            if (const auto it = track->second.find(source); it != track->second.end()) {
                existing = &it->second;
            }
        }

        if (const auto mark = subscribe_seq_.find(key); mark != subscribe_seq_.end()) {
            // A different epoch is a reset. Sequence distance does not apply, and accepting it
            // would cancel retention. 0 is greater than 65535 only inside the same epoch.
            if (incoming_epoch != mark->second.epoch) {
                return false;
            }
            const bool same = incoming == mark->second.seq;
            // The source left and came back with the same counter. A withdrawal has already
            // moved the stored sequence ahead of the old advertisement, so this cannot restore it.
            const bool resume = same && !mark->second.withdrawn && existing == nullptr;
            if (!SequenceIsNewer(incoming, mark->second.seq) && !resume) {
                return false;
            }
        }

        if (existing != nullptr) {
            *existing = subscribe_info;
        } else {
            subscribes_[hash].emplace(source, subscribe_info);
        }

        auto& record = subscribe_seq_[key];
        record.epoch = incoming_epoch;
        record.seq = incoming;
        record.withdrawn = false;
        record.discard_at.reset();
        return true;
    }

    bool ForwardingBase::IsLiveSubscribe(const SubscribeInfo& subscribe_info) const
    {
        std::lock_guard _(mutex_);

        const auto hash = subscribe_info.track.Key();
        const auto source = subscribe_info.track.source_node_id;
        const auto track = subscribes_.find(hash);
        if (track == subscribes_.end() || !track->second.contains(source)) {
            return false;
        }

        const auto mark = subscribe_seq_.find({ hash, source });
        if (mark == subscribe_seq_.end() || mark->second.withdrawn) {
            return false;
        }

        return mark->second.epoch == subscribe_info.details.epoch && mark->second.seq == subscribe_info.details.seq;
    }

    bool ForwardingBase::RemoveSubscribe(const SubscribeInfo& subscribe_info, bool force)
    {
        std::lock_guard _(mutex_);

        const auto hash = subscribe_info.track.Key();
        const auto source = subscribe_info.track.source_node_id;
        const auto incoming_epoch = subscribe_info.details.epoch;
        const auto incoming = subscribe_info.details.seq;
        const auto key = std::make_pair(hash, source);

        auto it = subscribes_.find(hash);
        if (it == subscribes_.end()) {
            return false;
        }

        auto sub_it = it->second.find(source);
        if (sub_it == it->second.end()) {
            return false;
        }

        auto stored_epoch = sub_it->second.details.epoch;
        auto stored = sub_it->second.details.seq;
        std::optional<std::chrono::steady_clock::time_point> discard_at;
        if (const auto mark = subscribe_seq_.find(key); mark != subscribe_seq_.end()) {
            stored_epoch = mark->second.epoch;
            stored = mark->second.seq;
            discard_at = mark->second.discard_at;
        }

        const bool same_epoch = incoming_epoch == stored_epoch;
        const bool newer = same_epoch && SequenceIsNewer(incoming, stored);
        if (!force && !newer) {
            return false;
        }

        it->second.erase(sub_it);
        if (it->second.empty()) {
            subscribes_.erase(it);
        }

        auto& record = subscribe_seq_[key];
        record.epoch = stored_epoch;
        record.seq = newer ? incoming : stored;
        // A source withdrawal moves the sequence forward inside the same epoch. Dropping the
        // entry because the source left the node table keeps the last advertisement resumable.
        record.withdrawn = !force;
        record.discard_at = discard_at;
        return true;
    }

    void ForwardingBase::SetLocalNode(NodeIdValueType node_id)
    {
        std::lock_guard _(mutex_);
        local_node_id_ = node_id;
    }

    void ForwardingBase::NoteSourceUnreachable(NodeIdValueType source, std::chrono::steady_clock::time_point now)
    {
        std::lock_guard _(mutex_);
        NoteSourceUnreachableUnlocked(source, now);
    }

    void ForwardingBase::NoteSourceReachable(NodeIdValueType source)
    {
        std::lock_guard _(mutex_);
        NoteSourceReachableUnlocked(source);
    }

    void ForwardingBase::ExpireSubscribeSequences(std::chrono::steady_clock::time_point now)
    {
        std::lock_guard _(mutex_);
        ExpireSubscribeSequencesUnlocked(now);
    }

    std::optional<std::uint16_t> ForwardingBase::StoredSequence(TrackKey track, NodeIdValueType source)
    {
        std::lock_guard _(mutex_);
        ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::now());
        const auto mark = subscribe_seq_.find({ track, source });
        if (mark == subscribe_seq_.end()) {
            return std::nullopt;
        }
        return mark->second.seq;
    }

    std::optional<std::uint16_t> ForwardingBase::StoredEpoch(TrackKey track, NodeIdValueType source)
    {
        std::lock_guard _(mutex_);
        ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::now());

        const auto mark = subscribe_seq_.find({ track, source });
        if (mark == subscribe_seq_.end()) {
            return std::nullopt;
        }
        return mark->second.epoch;
    }

    void ForwardingBase::SeedSequence(TrackKey track, NodeIdValueType source, std::uint16_t seq, std::uint16_t epoch)
    {
        std::lock_guard _(mutex_);
        auto& record = subscribe_seq_[{ track, source }];
        record.epoch = epoch;
        record.seq = seq;
        record.withdrawn = false;
        record.discard_at.reset();
    }

    std::vector<SavedSubscribeSequence> ForwardingBase::SequencesFor(NodeIdValueType source)
    {
        std::lock_guard _(mutex_);
        ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::now());

        std::vector<SavedSubscribeSequence> rows;
        for (const auto& [key, record] : subscribe_seq_) {
            if (key.second == source) {
                rows.push_back(SavedSubscribeSequence{ key.first, record.epoch, record.seq });
            }
        }
        return rows;
    }

    void ForwardingBase::NoteSourceUnreachableUnlocked(NodeIdValueType source,
                                                       std::chrono::steady_clock::time_point now)
    {
        if (local_node_id_ != 0 && source == local_node_id_) {
            return;
        }

        const auto deadline = now + kSubscribeSeqRetention;
        for (const auto& [hash, by_source] : subscribes_) {
            const auto it = by_source.find(source);
            if (it == by_source.end()) {
                continue;
            }
            const auto key = std::make_pair(hash, source);
            const auto entry_epoch = it->second.details.epoch;
            const auto entry_seq = it->second.details.seq;
            const auto mark = subscribe_seq_.find(key);
            if (mark == subscribe_seq_.end()) {
                auto& record = subscribe_seq_[key];
                record.epoch = entry_epoch;
                record.seq = entry_seq;
            } else if (mark->second.epoch == entry_epoch && SequenceIsNewer(entry_seq, mark->second.seq)) {
                mark->second.seq = entry_seq;
            }
        }

        for (auto& [key, record] : subscribe_seq_) {
            if (key.second != source) {
                continue;
            }
            // A later observation of the same removal must not extend the interval.
            if (!record.discard_at || deadline < *record.discard_at) {
                record.discard_at = deadline;
            }
        }
    }

    void ForwardingBase::NoteSourceReachableUnlocked(NodeIdValueType /*source*/)
    {
        // A node advertisement means the source is reachable again. The retention interval
        // still ends 30 seconds after this receiver removed the source. Only a greater
        // subscribe sequence in the same epoch cancels it. A different epoch does not.
    }

    void ForwardingBase::ExpireSubscribeSequencesUnlocked(std::chrono::steady_clock::time_point now)
    {
        for (auto it = subscribe_seq_.begin(); it != subscribe_seq_.end();) {
            if (!it->second.discard_at || now < *it->second.discard_at) {
                ++it;
                continue;
            }

            const auto hash = it->first.first;
            const auto source = it->first.second;
            it = subscribe_seq_.erase(it);

            if (const auto track = subscribes_.find(hash); track != subscribes_.end()) {
                track->second.erase(source);
                if (track->second.empty()) {
                    subscribes_.erase(track);
                }
            }
        }
    }

    std::optional<SubscribeInfo> ForwardingBase::GetSubscribe(TrackKey track, NodeIdValueType src_node_id)
    {
        std::lock_guard _(mutex_);

        const auto by_source = subscribes_.find(track);
        if (by_source == subscribes_.end()) {
            return std::nullopt;
        }
        const auto it = by_source->second.find(src_node_id);
        if (it == by_source->second.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    std::vector<std::size_t> ForwardingBase::PrefixHashNamespaceTuples(const NameSpace& name_space)
    {
        const auto& entries = name_space.GetHashes();
        std::vector<std::size_t> hashes(entries.size());

        uint64_t hash = 0;
        for (std::size_t i = 0; i < hashes.size(); ++i) {
            hash_combine(hash, entries[i]);
            hashes[i] = hash;
        }

        return hashes;
    }

    void ForwardingBase::IndexAnnouncePrefix(const AnnounceInfo& announce_info)
    {
        const auto scope_id = announce_info.track.scope_id;
        for (const auto& prefix_hash : PrefixHashNamespaceTuples(announce_info.track.name_space)) {
            prefix_lookup_announces_[{ scope_id, prefix_hash }].insert(announce_info.track.Key());
        }
    }

    void ForwardingBase::UnindexAnnouncePrefix(const AnnounceInfo& announce_info)
    {
        const auto scope_id = announce_info.track.scope_id;
        for (const auto& prefix_hash : PrefixHashNamespaceTuples(announce_info.track.name_space)) {
            const auto prefix_lookup_it = prefix_lookup_announces_.find({ scope_id, prefix_hash });
            if (prefix_lookup_it == prefix_lookup_announces_.end()) {
                continue;
            }

            prefix_lookup_it->second.erase(announce_info.track.Key());
            if (prefix_lookup_it->second.empty()) {
                prefix_lookup_announces_.erase(prefix_lookup_it);
            }
        }
    }

    bool ForwardingBase::AddAnnounce(const AnnounceInfo& announce_info)
    {
        return StoreAnnounce(announce_info, std::nullopt);
    }

    bool ForwardingBase::AddAnnounce(const AnnounceInfo& announce_info, PeerSessionId session_id)
    {
        return StoreAnnounce(announce_info, session_id);
    }

    bool ForwardingBase::StoreAnnounce(const AnnounceInfo& announce_info, std::optional<PeerSessionId> session_id)
    {
        std::lock_guard _(mutex_);

        // Bit 0 of flags is the namespace. An empty track name has the same hash as that namespace.
        const uint8_t kind = AnnounceKind(announce_info);
        const auto hash = announce_info.track.Key();
        const auto source_id = announce_info.track.source_node_id;
        if (session_id) {
            // This session has not passed on the origin's withdraw, so this may be a copy of the
            // announce it ended.
            if (const auto hold = announce_holds_.find({ hash, source_id, kind });
                hold != announce_holds_.end() && !hold->second.passed.contains(*session_id)) {
                return false;
            }
        }
        auto& by_source = announces_[hash];
        auto existing = by_source.find(source_id);
        const bool have = existing != by_source.end();

        AnnounceCarriers* learned = nullptr;
        if (auto hash_it = announce_carriers_.find(hash); hash_it != announce_carriers_.end()) {
            if (auto source_it = hash_it->second.find(source_id); source_it != hash_it->second.end()) {
                learned = &source_it->second;
            }
        }

        // A publish that originated here has no carrier record. Attaching a peer to it would
        // let that peer withdraw the local announce.
        if (session_id && have && learned == nullptr) {
            if ((existing->second.details.kinds & kind) != 0) {
                return false;
            }
            existing->second.details.kinds |= kind;
            return true;
        }

        if (session_id) {
            auto& box = announce_carriers_[hash][source_id];
            auto& held = box.sessions[*session_id];
            held = static_cast<uint8_t>(held | kind);
            box.detached = static_cast<uint8_t>(box.detached & static_cast<uint8_t>(~kind));
        }

        if (have) {
            if ((existing->second.details.kinds & kind) != 0) {
                return false;
            }
            existing->second.details.kinds |= kind;
            return true;
        }

        auto [stored, is_new] = by_source.emplace(source_id, announce_info);
        stored->second.details.kinds = kind;
        if (!is_new) {
            return false;
        }

        IndexAnnouncePrefix(announce_info);
        return true;
    }

    bool ForwardingBase::RemoveAnnounce(const AnnounceInfo& announce_info)
    {
        return ClearAnnounce(announce_info, std::nullopt);
    }

    bool ForwardingBase::RemoveAnnounce(const AnnounceInfo& announce_info, PeerSessionId session_id)
    {
        return ClearAnnounce(announce_info, session_id);
    }

    bool ForwardingBase::ClearAnnounce(const AnnounceInfo& announce_info, std::optional<PeerSessionId> session_id)
    {
        std::lock_guard _(mutex_);

        const uint8_t kind = AnnounceKind(announce_info);
        const auto hash = announce_info.track.Key();
        const auto source_id = announce_info.track.source_node_id;
        const bool origin_withdraw = (announce_info.details.flags & AnnounceDetails::kOriginWithdraw) != 0;
        if (session_id && origin_withdraw) {
            // Copies of the ended announce may still be on their way, whether or not this node has it.
            auto [hold, started] = announce_holds_.try_emplace({ hash, source_id, kind });
            if (started) {
                hold->second.since = std::chrono::steady_clock::now();
            }
            hold->second.passed.insert(*session_id);
        }

        auto anno_it = announces_.find(hash);
        if (anno_it == announces_.end()) {
            return false;
        }

        auto source = anno_it->second.find(source_id);
        if (source == anno_it->second.end() || (source->second.details.kinds & kind) == 0) {
            return false;
        }

        auto hash_carriers = announce_carriers_.find(hash);
        AnnounceCarriers* box = nullptr;
        if (hash_carriers != announce_carriers_.end()) {
            if (auto source_carriers = hash_carriers->second.find(source_id);
                source_carriers != hash_carriers->second.end()) {
                box = &source_carriers->second;
            }
        }

        if (session_id) {
            // Not learned from a peer. A local publish stays until this node withdraws it.
            if (box == nullptr) {
                return false;
            }

            bool held = false;
            if (auto session = box->sessions.find(*session_id); session != box->sessions.end() &&
                                                                 (session->second & kind) != 0) {
                held = true;
                session->second = static_cast<uint8_t>(session->second & static_cast<uint8_t>(~kind));
                if (session->second == 0) {
                    box->sessions.erase(session);
                }
            }

            uint8_t still = 0;
            for (const auto& [_, bits] : box->sessions) {
                still = static_cast<uint8_t>(still | bits);
            }
            if ((still & kind) != 0) {
                // Another session still advertises it. The origin's withdraw ends that copy too,
                // unless this session had none: the other copy then came from a later announce.
                if (!origin_withdraw || !held) {
                    return false;
                }
            } else if (!held && (box->detached & kind) == 0) {
                // Nobody left is advertising it. A session that dropped earlier leaves the kind
                // detached so this withdraw can finish it. A session that never carried it cannot.
                return false;
            }
            box->detached = static_cast<uint8_t>(box->detached & static_cast<uint8_t>(~kind));
            if (origin_withdraw) {
                // Each other session may still send a copy of the announce this withdraw ends.
                announce_holds_[{ hash, source_id, kind }] =
                  AnnounceHold{ .passed = { *session_id }, .since = std::chrono::steady_clock::now() };
            }
        }
        if (box != nullptr && (!session_id || origin_withdraw)) {
            for (auto session = box->sessions.begin(); session != box->sessions.end();) {
                session->second = static_cast<uint8_t>(session->second & static_cast<uint8_t>(~kind));
                if (session->second == 0) {
                    session = box->sessions.erase(session);
                } else {
                    ++session;
                }
            }
            box->detached = static_cast<uint8_t>(box->detached & static_cast<uint8_t>(~kind));
        }

        source->second.details.kinds = static_cast<uint8_t>(source->second.details.kinds & static_cast<uint8_t>(~kind));
        if (source->second.details.kinds != 0) {
            // The other kind still uses this hash. Keep the prefix index.
            return true;
        }

        UnindexAnnouncePrefix(announce_info);
        anno_it->second.erase(source);
        if (anno_it->second.empty()) {
            announces_.erase(anno_it);
        }
        if (hash_carriers != announce_carriers_.end()) {
            hash_carriers->second.erase(source_id);
            if (hash_carriers->second.empty()) {
                announce_carriers_.erase(hash_carriers);
            }
        }
        return true;
    }

    void ForwardingBase::DetachAnnounceSession(PeerSessionId session_id)
    {
        // Session id 0 is a connection that has already been dropped. It is not a carrier.
        if (session_id == 0) {
            return;
        }

        std::lock_guard _(mutex_);
        for (auto& [_, by_source] : announce_carriers_) {
            for (auto& [_, box] : by_source) {
                auto session = box.sessions.find(session_id);
                if (session == box.sessions.end()) {
                    continue;
                }

                const uint8_t had = session->second;
                box.sessions.erase(session);
                uint8_t still = 0;
                for (const auto& [_, bits] : box.sessions) {
                    still = static_cast<uint8_t>(still | bits);
                }
                const uint8_t lost = static_cast<uint8_t>(had & static_cast<uint8_t>(~still));
                box.detached = static_cast<uint8_t>(box.detached | lost);
            }
        }

        for (auto hold = announce_holds_.begin(); hold != announce_holds_.end();) {
            hold->second.passed.erase(session_id);
            hold = hold->second.passed.empty() ? announce_holds_.erase(hold) : std::next(hold);
        }
    }

    void ForwardingBase::ExpireAnnounceHolds(std::chrono::steady_clock::time_point now)
    {
        std::lock_guard _(mutex_);
        std::erase_if(announce_holds_, [&](const auto& hold) { return now - hold.second.since >= kAnnounceHold; });
    }

    void ForwardingBase::DropLearnedAnnounces(NodeIdValueType self)
    {
        std::lock_guard _(mutex_);
        for (auto it = announces_.begin(); it != announces_.end();) {
            auto& by_source = it->second;
            for (auto source = by_source.begin(); source != by_source.end();) {
                if (source->first == self) {
                    ++source;
                    continue;
                }

                UnindexAnnouncePrefix(source->second);
                if (auto carriers = announce_carriers_.find(it->first); carriers != announce_carriers_.end()) {
                    carriers->second.erase(source->first);
                    if (carriers->second.empty()) {
                        announce_carriers_.erase(carriers);
                    }
                }
                source = by_source.erase(source);
            }

            if (by_source.empty()) {
                it = announces_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::set<NodeIdValueType> ForwardingBase::GetAnnounceIds(ScopeId scope_id,
                                                             NameSpace name_space,
                                                             std::vector<uint8_t> name,
                                                             bool exact)
    {
        std::set<NodeIdValueType> announces_ids;
        std::lock_guard _(mutex_);

        // Attempt to get a full match on namespace and/or namespace + name
        const auto th = TrackHash(name_space, name);
        auto it = announces_.find(TrackKey{ scope_id, th.track_fullname_hash });
        if (it != announces_.end()) {
            for (const auto& a_info : it->second) {
                announces_ids.emplace(a_info.first);
            }
        }

        if (!announces_ids.empty() || exact)
            return announces_ids;

        // prefix match
        const auto prefix_hashes = PrefixHashNamespaceTuples(name_space);

        auto p_it = prefix_lookup_announces_.find({ scope_id, prefix_hashes.back() });
        if (p_it != prefix_lookup_announces_.end()) {
            for (const auto& track : p_it->second) {
                auto it = announces_.find(track);
                if (it != announces_.end()) {
                    for (const auto& [nid, ai] : it->second) {
                        announces_ids.emplace(nid);
                    }
                }
            }
        }

        return announces_ids;
    }

    std::set<NodeIdValueType> ForwardingBase::GetNamespaceAnnounceIds(ScopeId scope_id, const NameSpace& name_space)
    {
        constexpr uint8_t kNamespaceKind = 0x1;
        std::set<NodeIdValueType> ids;
        std::lock_guard _(mutex_);

        const auto th = TrackHash(name_space, {});
        if (const auto it = announces_.find(TrackKey{ scope_id, th.track_fullname_hash }); it != announces_.end()) {
            for (const auto& [nid, info] : it->second) {
                if ((info.details.kinds & kNamespaceKind) != 0) {
                    ids.emplace(nid);
                }
            }
        }
        return ids;
    }

    std::weak_ptr<PeerSession> ForwardingBase::GetBestPeerSession(NodeIdValueType node_id)
    {
        std::lock_guard _(mutex_);

        auto it = nodes_best_.find(node_id);
        if (it != nodes_best_.end()) {
            return it->second;
        }
        return {};
    }

    bool ForwardingBase::SelectBestNode(NodeIdValueType node_id)
    {
        bool is_updated{ false };

        std::weak_ptr<PeerSession> best_peer_session;
        bool have_best{ false };
        NodeInfo best_node_info;

        auto best_it = nodes_best_.find(node_id);
        if (best_it != nodes_best_.end()) {
            if (const auto current = best_it->second.lock()) {
                const auto item = nodes_.find({ node_id, current->GetSessionId() });
                if (item != nodes_.end()) {
                    best_peer_session = current;
                    best_node_info = item->second.node_info;
                    have_best = true;
                }
            }
        }

        for (auto it = nodes_.lower_bound({ node_id, 0 }); it != nodes_.end(); it++) {
            auto& [key, node_item] = *it;

            if (key.first != node_id) {
                break;
            }

            const auto candidate = node_item.peer_session.lock();
            if (!candidate) {
                continue;
            }

            if (!have_best) {
                is_updated = true;
                best_peer_session = candidate;
                best_node_info = node_item.node_info;
                have_best = true;
                continue;
            }

            /**
             * Algorithm to select best peering session
             * TODO(tievens): Add more advance selectors, such as load, geo distance, ...
             *
             * Choose the node that first matches the below in the order defined:
             *
             * 1. Prefer the lower sum of metrics. The sum is the node metric plus each hop,
             *    plus any extra metric configured on the peering session used as the next hop.
             * 2. When the metric sums are equal, prefer fewer hops.
             * 3. When the hop counts are equal, prefer the lower total sRTT.
             *
             * Equal metric, hop count, and sRTT keep the peer already selected, so a repeated
             * advertisement does not move streams.
             */
            const auto candidate_metric = SelectionCost(node_item.node_info, candidate);
            const auto best_metric = SelectionCost(best_node_info, best_peer_session.lock());
            const auto candidate_hops = node_item.node_info.path.size();
            const auto best_hops = best_node_info.path.size();
            const bool lower_metric = candidate_metric < best_metric;
            const bool same_metric_fewer_hops = candidate_metric == best_metric && candidate_hops < best_hops;
            const bool same_metric_hops_lower_rtt = candidate_metric == best_metric && candidate_hops == best_hops &&
                                                    node_item.node_info.SumSrtt() < best_node_info.SumSrtt();
            if (lower_metric || same_metric_fewer_hops || same_metric_hops_lower_rtt) {
                is_updated = true;
                best_peer_session = candidate;
                best_node_info = node_item.node_info;
            }
        }

        if (is_updated) {
            nodes_best_[node_id] = best_peer_session;

            SPDLOG_DEBUG("Forwarding Table Dump BEGIN ------------------------------");

            // A removed peer drops its QUIC connection before this runs, so its session id is
            // already 0 and no longer matches the table key. Skip those rows. nodes_.at() would
            // throw and skip moving subscribers onto the path that remains.
            for (const auto& node : nodes_best_) {
                const auto session = node.second.lock();
                if (!session) {
                    continue;
                }
                const auto node_item = nodes_.find({ node.first, session->GetSessionId() });
                if (node_item == nodes_.end()) {
                    continue;
                }
                SPDLOG_DEBUG("Forwarding table node id: {} contact {} best via peer_session id: {} contact: {} "
                             "path_len: {} sum_metric: {} sum_srtt: {}",
                             NodeId().Value(node.first),
                             node_item->second.node_info.contact,
                             session->GetSessionId(),
                             session->remote_node_info_.contact,
                             node_item->second.node_info.path.size(),
                             node_item->second.node_info.SumMetric(),
                             node_item->second.node_info.SumSrtt());
            }
            SPDLOG_DEBUG("Forwarding Table Dump DONE ------------------------------");
        }

        return is_updated;
    }

    std::map<PeerSessionId, ForwardingBase::SessionForwardingCounts> ForwardingBase::ForwardingCountsBySession() const
    {
        std::lock_guard _(mutex_);

        std::map<PeerSessionId, SessionForwardingCounts> counts;

        // Local publishes sent to a peer to satisfy a subscribe. One entry is one track.
        for (const auto& entry : client_fib_) {
            const auto session_id = entry.first.second;
            if (session_id == 0) {
                continue;
            }
            counts[session_id].subscribe_tracks++;
            counts[session_id].active_streams += entry.second.streams.size();
        }

        // Objects received from a peer and sent on to another peer or to a local subscriber.
        for (const auto& entry : peer_fib_) {
            const auto& egress = entry.second;
            if (egress.empty()) {
                continue;
            }

            const auto ingress_id = entry.first.first;
            if (ingress_id != 0) {
                counts[ingress_id].publishes++;
            }

            for (const auto& egress_entry : egress) {
                const auto egress_id = egress_entry.first;
                if (egress_id == 0) {
                    continue;
                }
                counts[egress_id].subscribe_tracks++;
                counts[egress_id].active_streams += egress_entry.second.streams.size();
            }
        }

        return counts;
    }

    bool SaveSubscribeSequenceFile(const std::filesystem::path& path, const std::vector<SavedSubscribeSequence>& rows)
    {
        std::error_code ec;
        if (const auto parent = path.parent_path(); !parent.empty()) {
            std::filesystem::create_directories(parent, ec);
        }

        const auto temporary = std::filesystem::path(path.string() + ".tmp");
        {
            std::ofstream out(temporary, std::ios::trunc);
            if (!out) {
                return false;
            }

            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
            out << "3 " << now << '\n';
            for (const auto& row : rows) {
                out << row.track.scope_id.value << ' ' << row.track.fullname_hash << ' ' << row.epoch << ' ' << row.seq
                    << '\n';
            }
            out.close();
            if (!out) {
                std::filesystem::remove(temporary, ec);
                return false;
            }
        }

        std::filesystem::rename(temporary, path, ec);
        if (ec) {
            std::filesystem::remove(temporary, ec);
            return false;
        }
        return true;
    }

    std::vector<SavedSubscribeSequence> LoadSubscribeSequenceFile(const std::filesystem::path& path)
    {
        std::ifstream in(path);
        if (!in) {
            return {};
        }

        int version = 0;
        long long stamp = 0;
        in >> version >> stamp;
        if (!in || version < 1 || version > 3 || stamp <= 0) {
            return {};
        }
        // The saved counter is still the last epoch and sequence this source sent, however old the file is.
        // A source that has the number continues from it. Version 1 has no epoch and continues at epoch 0.

        std::vector<SavedSubscribeSequence> rows;
        std::uint64_t hash = 0;
        unsigned int epoch = 0;
        unsigned int seq = 0;
        if (version == 1) {
            while (in >> hash >> seq) {
                if (seq > 65535) {
                    continue;
                }
                rows.push_back(
                  SavedSubscribeSequence{ TrackKey{ ScopeId{}, hash }, 0, static_cast<std::uint16_t>(seq) });
            }
            return rows;
        }

        std::uint64_t scope_id = 0;
        while ((version == 2 || in >> scope_id) && in >> hash >> epoch >> seq) {
            if (epoch > 65535 || seq > 65535) {
                continue;
            }
            rows.push_back(SavedSubscribeSequence{ TrackKey{ ScopeId{ scope_id }, hash },
                                                   static_cast<std::uint16_t>(epoch),
                                                   static_cast<std::uint16_t>(seq) });
        }
        return rows;
    }
}
