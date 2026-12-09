// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#include "engine.h"
#include "name.h"

#include "fabric/messages/request.h"
#include "fabric/messages/wire.h"

#define LOGGER config_.logger

namespace moq::fabric {
    namespace {
        constexpr ForwardingBase::StreamKey kFetchStreamKey{};
        constexpr SendFlags kReliable{ .reliable = true, .close_stream = false };

        bool IsRequest(MsgType type)
        {
            return type == MsgType::kTrackStatus || type == MsgType::kFetch;
        }

        std::vector<uint8_t> FetchStreamHeader(const PeerRequest& request, uint8_t priority)
        {
            DataHeader header;
            header.type = DataType::kFetchNewStream;
            header.requester_node_id = request.node_id;
            header.request_id = request.request_id;
            header.priority = priority;
            return header.Serialize();
        }

        void WriteStream(const std::pair<std::shared_ptr<PeerSession>, std::shared_ptr<QuicStream>>& target,
                         uint8_t priority,
                         uint32_t ttl,
                         std::shared_ptr<std::vector<uint8_t>> bytes)
        {
            const auto& [session, stream] = target;
            if (!session || !stream) {
                return;
            }
            session->OnConnectionThread(
              [session = session, stream = stream, priority, ttl, bytes = std::move(bytes)]() mutable {
                  session->SendData(priority, ttl, stream, kReliable, std::move(bytes));
              });
        }

        void EndStream(const std::pair<std::shared_ptr<PeerSession>, std::shared_ptr<QuicStream>>& target, bool reset)
        {
            const auto& [session, stream] = target;
            if (!session || !stream) {
                return;
            }
            session->OnConnectionThread([session = session, stream = stream, reset] {
                if (reset) {
                    session->CloseStream(stream, StreamClose::kReset);
                } else {
                    session->FinishStream(stream);
                }
            });
        }
    }

    bool Engine::SendRouted(NodeIdValueType dest, std::vector<uint8_t> msg)
    {
        const auto session = info_base_->GetBestPeerSession(dest).lock();
        if (!session) {
            return false;
        }
        return session->SendRouted(std::move(msg));
    }

    bool Engine::TakeRequest(std::uint64_t request_id)
    {
        std::lock_guard lock(info_base_->mutex_);
        return requests_.erase(request_id) != 0;
    }

    std::optional<RequestRoute> Engine::AddRequest(const FullName& track, bool fetch)
    {
        const auto publisher = info_base_->PublisherFor(track);
        if (!publisher) {
            return std::nullopt;
        }

        PendingRequest pending;
        pending.target = publisher->node_id;
        pending.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(config_.request_timeout_ms);
        pending.fetch = fetch;
        pending.encoding = publisher->encoding;

        const auto request_id = next_request_id_++;
        requests_.try_emplace(request_id, std::move(pending));
        return RequestRoute{ publisher->node_id, node_info_.id, request_id };
    }

    std::optional<std::uint64_t> Engine::RequestTrackStatus(const TrackName& name)
    {
        TrackStatusRequest request;
        request.track = ToFullName(name);

        std::lock_guard lock(info_base_->mutex_);
        const auto route = AddRequest(request.track, false);
        if (!route) {
            return std::nullopt;
        }
        request.route = *route;
        SendRouted(route->dest_node_id, request.Serialize());
        return route->request_id;
    }

    void Engine::AnswerTrackStatus(const PeerRequest& request, const TrackStatusOk& ok)
    {
        TrackStatusOkResponse response;
        response.route = RequestRoute{ request.node_id, node_info_.id, request.request_id };
        response.ok = ok;
        SendRouted(request.node_id, response.Serialize());
    }

    void Engine::RejectRequest(const PeerRequest& request, const RequestError& error)
    {
        SessionStream open;
        {
            std::lock_guard lock(info_base_->mutex_);
            if (const auto it = fetch_streams_.find(request); it != fetch_streams_.end()) {
                open = DropFetchStream(it);
            }
        }
        EndStream(open, true);

        RequestErrorResponse response;
        response.route = RequestRoute{ request.node_id, node_info_.id, request.request_id };
        response.error = error;
        SendRouted(request.node_id, response.Serialize());
    }

    std::optional<std::uint64_t> Engine::Fetch(const TrackName& name, const FetchParams& params)
    {
        FetchRequest request;
        request.track = ToFullName(name);
        request.params = params;

        std::lock_guard lock(info_base_->mutex_);
        const auto route = AddRequest(request.track, true);
        if (!route) {
            return std::nullopt;
        }
        request.route = *route;
        SendRouted(route->dest_node_id, request.Serialize());
        return route->request_id;
    }

    void Engine::SendFetchCancel(NodeIdValueType target, std::uint64_t request_id)
    {
        FetchCancelRequest cancel;
        cancel.route = RequestRoute{ target, node_info_.id, request_id };
        SendRouted(target, cancel.Serialize());
    }

    void Engine::CancelFetch(std::uint64_t request_id)
    {
        NodeIdValueType target{ 0 };
        {
            std::lock_guard lock(info_base_->mutex_);
            const auto it = requests_.find(request_id);
            if (it == requests_.end() || !it->second.fetch) {
                return;
            }
            target = it->second.target;
            requests_.erase(it);
        }
        SendFetchCancel(target, request_id);
    }

    bool Engine::EndRequestedStream(std::map<std::uint64_t, PendingRequest>::iterator it)
    {
        if (it->second.ended) {
            return false;
        }
        it->second.ended = true;
        if (it->second.answered) {
            requests_.erase(it);
        }
        return true;
    }

    std::shared_ptr<PeerSession> Engine::StartFetchStream(const PeerRequest& request, FetchStream& stream)
    {
        auto session = info_base_->GetBestPeerSession(request.node_id).lock();
        if (!session) {
            return nullptr;
        }
        stream.started = true;
        stream.egress_id = session->GetSessionId();
        stream.entry.peer_session = session;
        stream.entry.ArmOpen(kFetchStreamKey);
        return session;
    }

    bool Engine::AppendFetchStream(FetchStream& stream,
                                   const std::shared_ptr<std::vector<uint8_t>>& bytes,
                                   SessionStream& write)
    {
        if (stream.entry.QueueDuringOpen(kFetchStreamKey, bytes)) {
            return true;
        }
        const auto found = stream.entry.streams.find(kFetchStreamKey);
        if (found == stream.entry.streams.end()) {
            return false;
        }
        write = { stream.entry.peer_session.lock(), found->second };
        return write.first != nullptr;
    }

    Engine::SessionStream Engine::EndFetchStream(FetchStreams::iterator it, bool reset)
    {
        auto& entry = it->second.entry;
        if (entry.opening.contains(kFetchStreamKey)) {
            entry.DeferClose(kFetchStreamKey, reset);
            return {};
        }
        return DropFetchStream(it);
    }

    Engine::SessionStream Engine::DropFetchStream(FetchStreams::iterator it)
    {
        SessionStream open;
        const auto& entry = it->second.entry;
        if (const auto found = entry.streams.find(kFetchStreamKey); found != entry.streams.end()) {
            open = { entry.peer_session.lock(), found->second };
        }
        fetch_streams_.erase(it);
        return open;
    }

    void Engine::OpenFetchStream(const PeerRequest& request,
                                 const std::shared_ptr<PeerSession>& session,
                                 uint8_t priority,
                                 std::shared_ptr<std::vector<uint8_t>> first)
    {
        session->OnConnectionThread([this, request, session, priority, first = std::move(first)]() mutable {
            auto egress = OpenEgressStream(*session, priority, kFetchStreamKey, [&]() -> ForwardingBase::FibEntry* {
                const auto it = fetch_streams_.find(request);
                if (it == fetch_streams_.end()) {
                    return nullptr;
                }
                return &it->second.entry;
            });

            if (egress.stream == nullptr) {
                bool known = false;
                bool publisher = false;
                {
                    std::lock_guard lock(info_base_->mutex_);
                    if (const auto it = fetch_streams_.find(request); it != fetch_streams_.end()) {
                        known = true;
                        publisher = !it->second.ingress;
                        fetch_streams_.erase(it);
                    }
                }
                if (!known) {
                    return;
                }
                RejectRequest(request, RequestError{ kRequestInternalError, "fetch stream did not open" });
                if (auto* delegate = LoadDelegate(); delegate != nullptr && publisher) {
                    delegate->OnPeerFetchCancel(request);
                }
                return;
            }

            WriteEgressStream(*session, priority, config_.object_ttl_ms, kReliable, egress, std::move(first));
            if (egress.close) {
                std::lock_guard lock(info_base_->mutex_);
                fetch_streams_.erase(request);
            }
        });
    }

    void Engine::AcceptFetch(const PeerRequest& request, const FetchOk& ok)
    {
        FetchOkResponse response;
        response.route = RequestRoute{ request.node_id, node_info_.id, request.request_id };
        response.ok = ok;
        SendRouted(request.node_id, response.Serialize());
    }

    bool Engine::SendFetchData(const PeerRequest& request, std::shared_ptr<const std::vector<uint8_t>> data)
    {
        std::shared_ptr<PeerSession> session;
        SessionStream write;
        uint8_t priority{ 0 };
        auto bytes = std::make_shared<std::vector<uint8_t>>();
        {
            std::lock_guard lock(info_base_->mutex_);
            const auto it = fetch_streams_.find(request);
            if (it == fetch_streams_.end() || it->second.ingress || it->second.ended) {
                return false;
            }

            auto& stream = it->second;
            priority = stream.priority;
            if (!stream.started) {
                session = StartFetchStream(request, stream);
                if (!session) {
                    return false;
                }
                *bytes = FetchStreamHeader(request, priority);
                bytes->insert(bytes->end(), data->begin(), data->end());
            } else {
                bytes->insert(bytes->end(), data->begin(), data->end());
                if (!AppendFetchStream(stream, bytes, write)) {
                    return false;
                }
            }
        }

        if (session) {
            OpenFetchStream(request, session, priority, std::move(bytes));
        } else {
            WriteStream(write, priority, config_.object_ttl_ms, std::move(bytes));
        }
        return true;
    }

    void Engine::EndFetch(const PeerRequest& request, bool reset)
    {
        std::shared_ptr<PeerSession> session;
        SessionStream open;
        uint8_t priority{ 0 };
        {
            std::lock_guard lock(info_base_->mutex_);
            const auto it = fetch_streams_.find(request);
            if (it == fetch_streams_.end() || it->second.ingress || it->second.ended) {
                return;
            }

            auto& stream = it->second;
            stream.ended = true;
            priority = stream.priority;
            if (stream.started) {
                open = EndFetchStream(it, reset);
            } else if (reset) {
                fetch_streams_.erase(it);
            } else {
                // A fetch without objects is a stream with only the header.
                session = StartFetchStream(request, stream);
                if (!session) {
                    fetch_streams_.erase(it);
                    return;
                }
                stream.entry.DeferClose(kFetchStreamKey, false);
            }
        }

        if (session) {
            OpenFetchStream(
              request, session, priority, std::make_shared<std::vector<uint8_t>>(FetchStreamHeader(request, priority)));
            return;
        }
        EndStream(open, reset);
    }

    void Engine::RoutedMessageReceived(MsgType type, std::span<const uint8_t> body)
    try {
        const auto route = ReadRoute(body);
        if (route.dest_node_id != node_info_.id) {
            auto msg = wire::StartMessage(type);
            msg.insert(msg.end(), body.begin(), body.end());
            if (SendRouted(route.dest_node_id, wire::FinishMessage(std::move(msg))) || !IsRequest(type)) {
                return;
            }
            RejectRequest(PeerRequest{ route.origin_node_id, route.request_id },
                          RequestError{ kRequestInternalError, "no route to " + NodeId().Value(route.dest_node_id) });
            return;
        }

        auto* delegate = LoadDelegate();
        const PeerRequest peer_request{ route.origin_node_id, route.request_id };
        switch (type) {
            case MsgType::kTrackStatus: {
                const TrackStatusRequest request(body);
                if (delegate != nullptr) {
                    delegate->OnPeerTrackStatus(peer_request, ToTrackName(request.track));
                }
                break;
            }

            case MsgType::kTrackStatusOk: {
                const TrackStatusOkResponse response(body);
                if (TakeRequest(route.request_id) && delegate != nullptr) {
                    delegate->OnPeerTrackStatusOk(route.request_id, response.ok);
                }
                break;
            }

            case MsgType::kRequestError: {
                const RequestErrorResponse response(body);
                if (TakeRequest(route.request_id) && delegate != nullptr) {
                    delegate->OnPeerRequestError(route.request_id, response.error);
                }
                break;
            }

            case MsgType::kFetch: {
                const FetchRequest request(body);
                {
                    std::lock_guard lock(info_base_->mutex_);
                    FetchStream stream;
                    stream.priority = request.params.priority;
                    fetch_streams_.try_emplace(peer_request, std::move(stream));
                }
                if (delegate != nullptr) {
                    delegate->OnPeerFetch(peer_request, ToTrackName(request.track), request.params);
                }
                break;
            }

            case MsgType::kFetchOk: {
                const FetchOkResponse response(body);
                std::optional<Encoding> encoding;
                {
                    std::lock_guard lock(info_base_->mutex_);
                    const auto it = requests_.find(route.request_id);
                    if (it != requests_.end() && it->second.fetch && !it->second.answered) {
                        it->second.answered = true;
                        encoding = it->second.encoding;
                        if (it->second.ended) {
                            requests_.erase(it);
                        }
                    }
                }
                if (encoding && delegate != nullptr) {
                    delegate->OnPeerFetchOk(route.request_id, response.ok, *encoding);
                }
                break;
            }

            case MsgType::kFetchCancel: {
                SessionStream open;
                bool known = false;
                {
                    std::lock_guard lock(info_base_->mutex_);
                    if (const auto it = fetch_streams_.find(peer_request);
                        it != fetch_streams_.end() && !it->second.ingress) {
                        open = DropFetchStream(it);
                        known = true;
                    }
                }
                EndStream(open, true);
                if (known && delegate != nullptr) {
                    delegate->OnPeerFetchCancel(peer_request);
                }
                break;
            }

            default:
                break;
        }
    } catch (const std::exception& e) {
        SPDLOG_LOGGER_WARN(LOGGER, "Dropping a malformed request or response: {}", e.what());
    }

    void Engine::ForwardFetchData(PeerSessionId peer_session_id,
                                  bool is_new_stream,
                                  uint64_t stream_id,
                                  const DataHeader& data_header,
                                  std::shared_ptr<const std::vector<uint8_t>> data,
                                  uint64_t data_offset)
    {
        const std::pair<PeerSessionId, std::uint64_t> ingress{ peer_session_id, stream_id };

        if (data_header.requester_node_id == node_info_.id) {
            const auto request_id = data_header.request_id;
            {
                std::lock_guard lock(info_base_->mutex_);
                const auto it = requests_.find(request_id);
                if (it == requests_.end() || !it->second.fetch) {
                    return;
                }
                if (is_new_stream && !it->second.stream) {
                    it->second.stream = ingress;
                }
                if (it->second.stream != ingress) {
                    return;
                }
            }

            if (data->size() <= data_offset) {
                return;
            }
            auto payload = data;
            if (data_offset != 0) {
                payload = std::make_shared<std::vector<uint8_t>>(data->begin() + data_offset, data->end());
            }
            if (auto* delegate = LoadDelegate()) {
                delegate->OnPeerFetchData(request_id, std::move(payload));
            }
            return;
        }

        const PeerRequest request{ data_header.requester_node_id, data_header.request_id };
        std::shared_ptr<PeerSession> session;
        SessionStream write;
        auto bytes = std::make_shared<std::vector<uint8_t>>(data->begin(), data->end());
        {
            std::lock_guard lock(info_base_->mutex_);
            if (is_new_stream) {
                const auto [it, inserted] = fetch_streams_.try_emplace(request);
                if (!inserted) {
                    return;
                }
                it->second.priority = data_header.priority;
                it->second.ingress = ingress;
                session = StartFetchStream(request, it->second);
                if (!session) {
                    fetch_streams_.erase(it);
                    return;
                }
            } else {
                const auto it = fetch_streams_.find(request);
                if (it == fetch_streams_.end() || it->second.ingress != ingress ||
                    !AppendFetchStream(it->second, bytes, write)) {
                    return;
                }
            }
        }

        if (session) {
            OpenFetchStream(request, session, data_header.priority, std::move(bytes));
        } else {
            WriteStream(write, data_header.priority, config_.object_ttl_ms, std::move(bytes));
        }
    }

    void Engine::CloseFetchStream(PeerSessionId peer_session_id,
                                  uint64_t stream_id,
                                  const DataHeader& data_header,
                                  StreamClose flag)
    {
        const std::pair<PeerSessionId, std::uint64_t> ingress{ peer_session_id, stream_id };
        const bool reset = flag != StreamClose::kFin;

        if (data_header.requester_node_id == node_info_.id) {
            const auto request_id = data_header.request_id;
            NodeIdValueType target{ 0 };
            {
                // An unanswered fetch stays, so a REQUEST_ERROR that follows a reset still arrives.
                std::lock_guard lock(info_base_->mutex_);
                const auto it = requests_.find(request_id);
                if (it == requests_.end() || it->second.stream != ingress) {
                    return;
                }
                target = it->second.target;
                if (!EndRequestedStream(it)) {
                    return;
                }
            }
            if (reset) {
                SendFetchCancel(target, request_id);
            }
            if (auto* delegate = LoadDelegate()) {
                delegate->OnPeerFetchEnd(request_id, reset);
            }
            return;
        }

        SessionStream open;
        {
            std::lock_guard lock(info_base_->mutex_);
            const auto it = fetch_streams_.find(PeerRequest{ data_header.requester_node_id, data_header.request_id });
            if (it == fetch_streams_.end() || it->second.ingress != ingress) {
                return;
            }
            open = EndFetchStream(it, reset);
        }
        EndStream(open, reset);
    }

    void Engine::PurgeFetches(PeerSessionId session_id)
    {
        std::vector<std::pair<std::uint64_t, NodeIdValueType>> ended;
        std::vector<PeerRequest> cancelled;
        std::vector<SessionStream> resets;
        {
            std::lock_guard lock(info_base_->mutex_);
            for (auto it = requests_.begin(); it != requests_.end();) {
                const auto current = it++;
                if (current->second.stream && current->second.stream->first == session_id) {
                    const auto request = std::pair{ current->first, current->second.target };
                    if (EndRequestedStream(current)) {
                        ended.push_back(request);
                    }
                }
            }

            for (auto it = fetch_streams_.begin(); it != fetch_streams_.end();) {
                const auto current = it++;
                const auto& stream = current->second;
                if (stream.ingress && stream.ingress->first == session_id) {
                    resets.push_back(DropFetchStream(current));
                } else if (stream.started && stream.egress_id == session_id) {
                    if (!stream.ingress) {
                        cancelled.push_back(current->first);
                    }
                    fetch_streams_.erase(current);
                }
            }
        }

        for (const auto& open : resets) {
            EndStream(open, true);
        }
        for (const auto& [request_id, target] : ended) {
            SendFetchCancel(target, request_id);
        }
        auto* delegate = LoadDelegate();
        if (delegate == nullptr) {
            return;
        }
        for (const auto& [request_id, _] : ended) {
            delegate->OnPeerFetchEnd(request_id, true);
        }
        for (const auto& request : cancelled) {
            delegate->OnPeerFetchCancel(request);
        }
    }

    void Engine::ExpireRequests(std::chrono::steady_clock::time_point now)
    {
        struct Failed
        {
            std::uint64_t request_id{ 0 };
            NodeIdValueType target{ 0 };
            bool fetch{ false };
            RequestError error;
        };
        std::vector<Failed> failed;
        std::vector<PeerRequest> cancelled;
        std::vector<SessionStream> resets;
        {
            std::lock_guard lock(info_base_->mutex_);
            for (auto it = requests_.begin(); it != requests_.end();) {
                const auto& pending = it->second;
                // The deadline covers the answer and, for a fetch, the start of its stream.
                const bool timed_out = now >= pending.deadline && !(pending.answered && pending.stream);
                const bool unreachable = !pending.stream && info_base_->GetBestPeerSession(pending.target).expired();
                if (!timed_out && !unreachable) {
                    ++it;
                    continue;
                }
                auto error = timed_out ? RequestError{ kRequestTimeout, "request timed out" }
                                       : RequestError{ kRequestInternalError, "publisher is unreachable" };
                failed.push_back(Failed{ it->first, pending.target, pending.fetch, std::move(error) });
                it = requests_.erase(it);
            }

            for (auto it = fetch_streams_.begin(); it != fetch_streams_.end();) {
                const auto current = it++;
                if (!current->second.ingress && info_base_->GetBestPeerSession(current->first.node_id).expired()) {
                    cancelled.push_back(current->first);
                    resets.push_back(DropFetchStream(current));
                }
            }
        }

        for (const auto& open : resets) {
            EndStream(open, true);
        }
        for (const auto& request : failed) {
            if (request.fetch) {
                SendFetchCancel(request.target, request.request_id);
            }
        }

        auto* delegate = LoadDelegate();
        if (delegate == nullptr) {
            return;
        }
        for (const auto& request : failed) {
            delegate->OnPeerRequestError(request.request_id, request.error);
        }
        for (const auto& request : cancelled) {
            delegate->OnPeerFetchCancel(request);
        }
    }

} // namespace moq::fabric
