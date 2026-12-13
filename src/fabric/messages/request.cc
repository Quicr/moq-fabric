// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include "request.h"
#include "wire.h"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace moq::fabric {
    using wire::Append;
    using wire::Read;

    namespace {
        void AppendRoute(std::vector<uint8_t>& data, const RequestRoute& route)
        {
            Append(data, route.dest_node_id);
            Append(data, route.origin_node_id);
            Append(data, route.request_id);
        }

        GroupOrder ReadGroupOrder(wire::Cursor& it, const wire::Cursor end)
        {
            const auto value = Read<uint8_t>(it, end);
            if (value != static_cast<uint8_t>(GroupOrder::kAscending) &&
                value != static_cast<uint8_t>(GroupOrder::kDescending)) {
                throw std::invalid_argument("group order is not ascending or descending");
            }
            return static_cast<GroupOrder>(value);
        }

        Location ReadLocation(wire::Cursor& it, const wire::Cursor end)
        {
            Location location;
            location.group = Read<uint64_t>(it, end);
            location.object = Read<uint64_t>(it, end);
            return location;
        }

        void AppendLocation(std::vector<uint8_t>& data, const Location& location)
        {
            Append(data, location.group);
            Append(data, location.object);
        }

        constexpr uint8_t kImmutableProperty = 0x1;

        std::vector<TrackProperty> ReadProperties(wire::Cursor& it, const wire::Cursor end)
        {
            const auto count = wire::ReadVarint(it, end);
            std::vector<TrackProperty> properties;
            for (uint64_t i = 0; i < count; ++i) {
                TrackProperty property;
                property.type = wire::ReadVarint(it, end);
                property.immutable = (Read<uint8_t>(it, end) & kImmutableProperty) != 0;
                if (property.type % 2 == 0) {
                    property.value = wire::ReadVarint(it, end);
                } else {
                    const auto size = wire::ReadVarint(it, end);
                    if (static_cast<uint64_t>(end - it) < size) {
                        throw std::out_of_range("Track property exceeds serialized data");
                    }
                    property.bytes.assign(it, it + static_cast<std::ptrdiff_t>(size));
                    it += static_cast<std::ptrdiff_t>(size);
                }
                properties.push_back(std::move(property));
            }
            return properties;
        }

        void AppendProperties(std::vector<uint8_t>& data, const std::vector<TrackProperty>& properties)
        {
            wire::AppendVarint(data, properties.size());
            for (const auto& property : properties) {
                wire::AppendVarint(data, property.type);
                data.push_back(property.immutable ? kImmutableProperty : 0);
                if (property.type % 2 == 0) {
                    wire::AppendVarint(data, property.value);
                } else {
                    wire::AppendVarint(data, property.bytes.size());
                    data.insert(data.end(), property.bytes.begin(), property.bytes.end());
                }
            }
        }
    }

    RequestRoute ReadRoute(std::span<const uint8_t> body)
    {
        auto it = body.begin();
        const auto end = body.end();
        RequestRoute route;
        route.dest_node_id = Read<uint64_t>(it, end);
        route.origin_node_id = Read<uint64_t>(it, end);
        route.request_id = Read<uint64_t>(it, end);
        return route;
    }

    TrackStatusRequest::TrackStatusRequest(std::span<const uint8_t> body)
      : route(ReadRoute(body))
    {
        auto it = body.begin() + RequestRoute::kSize;
        const auto end = body.end();
        track.scope_id = ScopeId{ Read<uint64_t>(it, end) };
        wire::ReadName(it, end, track.name_space, track.name);
    }

    std::vector<uint8_t> TrackStatusRequest::Serialize() const
    {
        auto data = wire::StartMessage(MsgType::kTrackStatus);
        AppendRoute(data, route);
        Append(data, track.scope_id.value);
        wire::AppendName(data, track.name_space, track.name);
        return wire::FinishMessage(std::move(data));
    }

    TrackStatusOkResponse::TrackStatusOkResponse(std::span<const uint8_t> body)
      : route(ReadRoute(body))
    {
        auto it = body.begin() + RequestRoute::kSize;
        const auto end = body.end();
        ok.group_order = ReadGroupOrder(it, end);
        if (Read<uint8_t>(it, end) != 0) {
            ok.largest = ReadLocation(it, end);
        }
        ok.properties = ReadProperties(it, end);
    }

    std::vector<uint8_t> TrackStatusOkResponse::Serialize() const
    {
        auto data = wire::StartMessage(MsgType::kTrackStatusOk);
        AppendRoute(data, route);
        data.push_back(static_cast<uint8_t>(ok.group_order));
        data.push_back(ok.largest.has_value() ? 1 : 0);
        if (ok.largest.has_value()) {
            AppendLocation(data, *ok.largest);
        }
        AppendProperties(data, ok.properties);
        return wire::FinishMessage(std::move(data));
    }

    FetchRequest::FetchRequest(std::span<const uint8_t> body)
      : route(ReadRoute(body))
    {
        auto it = body.begin() + RequestRoute::kSize;
        const auto end = body.end();
        track.scope_id = ScopeId{ Read<uint64_t>(it, end) };
        params.priority = Read<uint8_t>(it, end);
        params.group_order = ReadGroupOrder(it, end);
        params.start = ReadLocation(it, end);
        params.end = ReadLocation(it, end);
        wire::ReadName(it, end, track.name_space, track.name);
    }

    std::vector<uint8_t> FetchRequest::Serialize() const
    {
        auto data = wire::StartMessage(MsgType::kFetch);
        AppendRoute(data, route);
        Append(data, track.scope_id.value);
        data.push_back(params.priority);
        data.push_back(static_cast<uint8_t>(params.group_order));
        AppendLocation(data, params.start);
        AppendLocation(data, params.end);
        wire::AppendName(data, track.name_space, track.name);
        return wire::FinishMessage(std::move(data));
    }

    FetchOkResponse::FetchOkResponse(std::span<const uint8_t> body)
      : route(ReadRoute(body))
    {
        auto it = body.begin() + RequestRoute::kSize;
        const auto end = body.end();
        ok.group_order = ReadGroupOrder(it, end);
        ok.end_of_track = Read<uint8_t>(it, end) != 0;
        ok.end = ReadLocation(it, end);
        ok.properties = ReadProperties(it, end);
    }

    std::vector<uint8_t> FetchOkResponse::Serialize() const
    {
        auto data = wire::StartMessage(MsgType::kFetchOk);
        AppendRoute(data, route);
        data.push_back(static_cast<uint8_t>(ok.group_order));
        data.push_back(ok.end_of_track ? 1 : 0);
        AppendLocation(data, ok.end);
        AppendProperties(data, ok.properties);
        return wire::FinishMessage(std::move(data));
    }

    std::vector<uint8_t> FetchCancelRequest::Serialize() const
    {
        auto data = wire::StartMessage(MsgType::kFetchCancel);
        AppendRoute(data, route);
        return wire::FinishMessage(std::move(data));
    }

    RequestErrorResponse::RequestErrorResponse(std::span<const uint8_t> body)
      : route(ReadRoute(body))
    {
        auto it = body.begin() + RequestRoute::kSize;
        const auto end = body.end();
        error.code = Read<uint32_t>(it, end);
        const auto reason_size = Read<uint16_t>(it, end);
        if (static_cast<std::size_t>(end - it) < reason_size) {
            throw std::out_of_range("Request error reason exceeds serialized data");
        }
        error.reason.assign(it, it + reason_size);
    }

    std::vector<uint8_t> RequestErrorResponse::Serialize() const
    {
        // Parentheses stop a Windows max macro from rewriting this call.
        const auto reason_size = static_cast<uint16_t>(
          (std::min)(error.reason.size(), static_cast<std::size_t>((std::numeric_limits<uint16_t>::max)())));
        auto data = wire::StartMessage(MsgType::kRequestError);
        AppendRoute(data, route);
        Append(data, error.code);
        Append(data, reason_size);
        data.insert(data.end(), error.reason.begin(), error.reason.begin() + reason_size);
        return wire::FinishMessage(std::move(data));
    }

} // namespace moq::fabric
