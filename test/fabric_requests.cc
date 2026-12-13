// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#include <doctest/doctest.h>

#include "fabric/messages/request.h"

#include <span>
#include <stdexcept>
#include <string>

using namespace std::string_literals;
using namespace moq::fabric;

namespace {
    const RequestRoute kRoute{ 0x1111222233334444, 0x5555666677778888, 0x99 };

    std::span<const uint8_t> Body(const std::vector<uint8_t>& message)
    {
        return std::span<const uint8_t>(message).subspan(kCommonHeadersSize);
    }

    void CheckHeader(const std::vector<uint8_t>& message, MsgType type)
    {
        REQUIRE_GE(message.size(), kCommonHeadersSize);
        CHECK_EQ(message[0], kProtocolVersion);
        CHECK_EQ(ValueOf<uint16_t>({ message.begin() + 1, message.begin() + 3 }), static_cast<uint16_t>(type));
        CHECK_EQ(ValueOf<uint32_t>({ message.begin() + 3, message.begin() + 7 }), message.size() - kCommonHeadersSize);
    }

    void CheckRoute(const RequestRoute& route)
    {
        CHECK_EQ(route.dest_node_id, kRoute.dest_node_id);
        CHECK_EQ(route.origin_node_id, kRoute.origin_node_id);
        CHECK_EQ(route.request_id, kRoute.request_id);
    }

    void CheckProperties(const std::vector<TrackProperty>& actual, const std::vector<TrackProperty>& expected)
    {
        REQUIRE_EQ(actual.size(), expected.size());
        for (std::size_t i = 0; i < expected.size(); ++i) {
            CAPTURE(i);
            CHECK_EQ(actual[i].type, expected[i].type);
            CHECK_EQ(actual[i].value, expected[i].value);
            CHECK_EQ(actual[i].bytes, expected[i].bytes);
            CHECK_EQ(actual[i].immutable, expected[i].immutable);
        }
    }
}

TEST_CASE("Track status request round trip")
{
    TrackStatusRequest request;
    request.route = kRoute;
    request.track = FullName{ NameSpace{ "live"s, "camera"s }, { 'h', 'd' }, ScopeId{ 42 } };

    const auto message = request.Serialize();
    CheckHeader(message, MsgType::kTrackStatus);

    const TrackStatusRequest decoded(Body(message));
    CheckRoute(decoded.route);
    CHECK_EQ(decoded.track.scope_id, ScopeId{ 42 });
    CHECK_EQ(decoded.track.name_space, request.track.name_space);
    CHECK_EQ(decoded.track.name, request.track.name);
}

TEST_CASE("Track status OK round trip with and without a largest location")
{
    TrackStatusOkResponse response;
    response.route = kRoute;
    response.ok.group_order = GroupOrder::kDescending;
    response.ok.largest = Location{ 12, 34 };

    auto message = response.Serialize();
    CheckHeader(message, MsgType::kTrackStatusOk);
    const TrackStatusOkResponse with_largest(Body(message));
    CheckRoute(with_largest.route);
    CHECK(with_largest.ok.group_order == GroupOrder::kDescending);
    REQUIRE(with_largest.ok.largest.has_value());
    CHECK_EQ(with_largest.ok.largest->group, 12);
    CHECK_EQ(with_largest.ok.largest->object, 34);

    response.ok.largest.reset();
    message = response.Serialize();
    CheckHeader(message, MsgType::kTrackStatusOk);
    const TrackStatusOkResponse without_largest(Body(message));
    CHECK_FALSE(without_largest.ok.largest.has_value());
}

TEST_CASE("Track status OK carries track properties by type parity")
{
    TrackStatusOkResponse response;
    response.route = kRoute;
    response.ok.largest = Location{ 1, 2 };
    response.ok.properties = {
        TrackProperty{ 0x2, 2000, {}, false },
        TrackProperty{ 0x3, 0, { 'a', 'b', 'c' }, true },
        TrackProperty{ 0x3ffffffffffffffe, 0xffffffffffffffff, {}, true },
        TrackProperty{ 0x4, 7, { 'x' }, false },
        TrackProperty{ 0x5, 9, { 'y' }, false },
    };

    const auto message = response.Serialize();
    CheckHeader(message, MsgType::kTrackStatusOk);
    const auto body = Body(message);
    const TrackStatusOkResponse decoded(body);
    REQUIRE(decoded.ok.largest.has_value());
    CHECK_EQ(decoded.ok.largest->object, 2);
    CheckProperties(decoded.ok.properties,
                    {
                      TrackProperty{ 0x2, 2000, {}, false },
                      TrackProperty{ 0x3, 0, { 'a', 'b', 'c' }, true },
                      TrackProperty{ 0x3ffffffffffffffe, 0xffffffffffffffff, {}, true },
                      TrackProperty{ 0x4, 7, {}, false },
                      TrackProperty{ 0x5, 0, { 'y' }, false },
                    });

    CHECK_THROWS_AS(TrackStatusOkResponse(body.first(body.size() - 1)), std::out_of_range);
}

TEST_CASE("Request error round trip")
{
    RequestErrorResponse response;
    response.route = kRoute;
    response.error = RequestError{ 0x10, "does not exist" };

    const auto message = response.Serialize();
    CheckHeader(message, MsgType::kRequestError);

    const RequestErrorResponse decoded(Body(message));
    CheckRoute(decoded.route);
    CHECK_EQ(decoded.error.code, 0x10);
    CHECK_EQ(decoded.error.reason, "does not exist");
}

TEST_CASE("Fetch round trip")
{
    FetchRequest request;
    request.route = kRoute;
    request.track = FullName{ NameSpace{ "live"s, "camera"s }, { 'h', 'd' }, ScopeId{ 7 } };
    request.params.priority = 9;
    request.params.group_order = GroupOrder::kDescending;
    request.params.start = Location{ 1, 2 };
    request.params.end = Location{ 3, 4 };

    const auto message = request.Serialize();
    CheckHeader(message, MsgType::kFetch);

    const FetchRequest decoded(Body(message));
    CheckRoute(decoded.route);
    CHECK_EQ(decoded.track.scope_id, ScopeId{ 7 });
    CHECK_EQ(decoded.track.name_space, request.track.name_space);
    CHECK_EQ(decoded.track.name, request.track.name);
    CHECK_EQ(decoded.params.priority, 9);
    CHECK(decoded.params.group_order == GroupOrder::kDescending);
    CHECK_EQ(decoded.params.start.group, 1);
    CHECK_EQ(decoded.params.start.object, 2);
    CHECK_EQ(decoded.params.end.group, 3);
    CHECK_EQ(decoded.params.end.object, 4);
}

TEST_CASE("Fetch OK and fetch cancel round trip")
{
    FetchOkResponse response;
    response.route = kRoute;
    response.ok.group_order = GroupOrder::kDescending;
    response.ok.end_of_track = true;
    response.ok.end = Location{ 5, 6 };
    response.ok.properties = {
        TrackProperty{ 0x4, 30000, {}, false },
        TrackProperty{ 0x7, 0, { 'z' }, true },
    };

    const auto message = response.Serialize();
    CheckHeader(message, MsgType::kFetchOk);
    const FetchOkResponse decoded(Body(message));
    CheckRoute(decoded.route);
    CHECK(decoded.ok.group_order == GroupOrder::kDescending);
    CHECK(decoded.ok.end_of_track);
    CHECK_EQ(decoded.ok.end.group, 5);
    CHECK_EQ(decoded.ok.end.object, 6);
    CheckProperties(decoded.ok.properties, response.ok.properties);

    FetchCancelRequest cancel;
    cancel.route = kRoute;
    const auto cancel_message = cancel.Serialize();
    CheckHeader(cancel_message, MsgType::kFetchCancel);
    CHECK_EQ(cancel_message.size(), kCommonHeadersSize + RequestRoute::kSize);
    CheckRoute(ReadRoute(Body(cancel_message)));
}

TEST_CASE("Request messages reject truncated bodies and unknown group orders")
{
    TrackStatusRequest request;
    request.route = kRoute;
    request.track = FullName{ NameSpace{ "live"s }, { 't' }, ScopeId{} };
    const auto message = request.Serialize();
    const auto body = Body(message);
    CHECK_THROWS_AS(ReadRoute(body.first(RequestRoute::kSize - 1)), std::out_of_range);
    CHECK_THROWS_AS(TrackStatusRequest(body.first(body.size() - 1)), std::out_of_range);

    RequestErrorResponse error;
    error.route = kRoute;
    error.error = RequestError{ 0x2, "late" };
    const auto error_message = error.Serialize();
    const auto error_body = Body(error_message);
    CHECK_THROWS_AS(RequestErrorResponse(error_body.first(error_body.size() - 1)), std::out_of_range);

    TrackStatusOkResponse ok;
    ok.route = kRoute;
    auto ok_message = ok.Serialize();
    ok_message[kCommonHeadersSize + RequestRoute::kSize] = 0;
    CHECK_THROWS_AS(TrackStatusOkResponse(Body(ok_message)), std::invalid_argument);
}
