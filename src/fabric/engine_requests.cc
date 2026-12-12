// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#include "engine.h"
#include "name.h"

#include "fabric/messages/request.h"
#include "fabric/messages/wire.h"

#define LOGGER config_.logger

namespace moq::fabric {
    namespace {
        bool IsRequest(MsgType type)
        {
            return type == MsgType::kTrackStatus;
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
        const auto it = requests_.find(request_id);
        // ExpireRequests reports an expired request as a timeout.
        if (it == requests_.end() || it->second.Expired(std::chrono::steady_clock::now())) {
            return false;
        }
        requests_.erase(it);
        return true;
    }

    std::optional<std::uint64_t> Engine::RequestTrackStatus(const TrackName& name)
    {
        TrackStatusRequest request;
        request.track = ToFullName(name);

        std::lock_guard lock(info_base_->mutex_);
        const auto publisher = info_base_->PublisherFor(request.track);
        if (!publisher) {
            return std::nullopt;
        }

        const auto request_id = next_request_id_++;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(config_.request_timeout_ms);
        requests_.try_emplace(request_id, PendingRequest{ *publisher, deadline });
        request.route = RequestRoute{ *publisher, node_info_.id, request_id };
        SendRouted(*publisher, request.Serialize());
        return request_id;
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
        RequestErrorResponse response;
        response.route = RequestRoute{ request.node_id, node_info_.id, request.request_id };
        response.error = error;
        SendRouted(request.node_id, response.Serialize());
    }

    void Engine::RoutedMessageReceived(MsgType type, std::span<const uint8_t> message)
    try {
        const auto body = message.subspan(kCommonHeadersSize);
        const auto route = ReadRoute(body);
        if (route.dest_node_id != node_info_.id) {
            if (SendRouted(route.dest_node_id, { message.begin(), message.end() }) || !IsRequest(type)) {
                return;
            }
            RejectRequest(PeerRequest{ route.origin_node_id, route.request_id },
                          RequestError{ kRequestInternalError, "no route to " + NodeId().Value(route.dest_node_id) });
            return;
        }

        auto* delegate = LoadDelegate();
        switch (type) {
            case MsgType::kTrackStatus: {
                const TrackStatusRequest request(body);
                if (delegate != nullptr) {
                    delegate->OnPeerTrackStatus(PeerRequest{ route.origin_node_id, route.request_id },
                                                ToTrackName(request.track));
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

            default:
                break;
        }
    } catch (const std::exception& e) {
        SPDLOG_LOGGER_WARN(LOGGER, "Dropping a malformed request or response: {}", e.what());
    }

    void Engine::ExpireRequests(std::chrono::steady_clock::time_point now)
    {
        std::vector<std::pair<std::uint64_t, RequestError>> failed;
        {
            std::lock_guard lock(info_base_->mutex_);
            for (auto it = requests_.begin(); it != requests_.end();) {
                if (it->second.Expired(now)) {
                    failed.emplace_back(it->first, RequestError{ kRequestTimeout, "request timed out" });
                } else if (info_base_->GetBestPeerSession(it->second.target).expired()) {
                    failed.emplace_back(it->first, RequestError{ kRequestInternalError, "publisher is unreachable" });
                } else {
                    ++it;
                    continue;
                }
                it = requests_.erase(it);
            }
        }

        auto* delegate = LoadDelegate();
        if (delegate == nullptr) {
            return;
        }
        for (const auto& [request_id, error] : failed) {
            delegate->OnPeerRequestError(request_id, error);
        }
    }

} // namespace moq::fabric
