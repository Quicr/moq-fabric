// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "fabric/common.h"
#include "fabric/messages/node_info.h"
#include "fabric/name.h"

#include <moq/fabric/types.h>

#include <span>
#include <vector>

namespace moq::fabric {

    /**
     * @brief Start of every request and response body
     *
     * @details Relays send the message toward `dest_node_id`. A request goes from the requester to the
     *      publisher and a response comes back, so the requester is `origin_node_id` on a request and
     *      `dest_node_id` on a response.
     */
    struct RequestRoute
    {
        static constexpr uint32_t kSize = 24;

        NodeIdValueType dest_node_id{ 0 };
        NodeIdValueType origin_node_id{ 0 };
        std::uint64_t request_id{ 0 };
    };

    RequestRoute ReadRoute(std::span<const uint8_t> body);

    /// TRACK_STATUS
    struct TrackStatusRequest
    {
        RequestRoute route;
        FullName track;

        TrackStatusRequest() = default;
        explicit TrackStatusRequest(std::span<const uint8_t> body);
        std::vector<uint8_t> Serialize() const;
    };

    /// TRACK_STATUS_OK
    struct TrackStatusOkResponse
    {
        RequestRoute route;
        TrackStatusOk ok;

        TrackStatusOkResponse() = default;
        explicit TrackStatusOkResponse(std::span<const uint8_t> body);
        std::vector<uint8_t> Serialize() const;
    };

    /// FETCH
    struct FetchRequest
    {
        RequestRoute route;
        FullName track;
        FetchParams params;

        FetchRequest() = default;
        explicit FetchRequest(std::span<const uint8_t> body);
        std::vector<uint8_t> Serialize() const;
    };

    /// FETCH_OK
    struct FetchOkResponse
    {
        RequestRoute route;
        FetchOk ok;

        FetchOkResponse() = default;
        explicit FetchOkResponse(std::span<const uint8_t> body);
        std::vector<uint8_t> Serialize() const;
    };

    /// FETCH_CANCEL. The route is the whole body.
    struct FetchCancelRequest
    {
        RequestRoute route;

        std::vector<uint8_t> Serialize() const;
    };

    /// REQUEST_ERROR
    struct RequestErrorResponse
    {
        RequestRoute route;
        RequestError error;

        RequestErrorResponse() = default;
        explicit RequestErrorResponse(std::span<const uint8_t> body);
        std::vector<uint8_t> Serialize() const;
    };

} // namespace moq::fabric
