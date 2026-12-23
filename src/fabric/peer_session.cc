// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#include "peer_session.h"
#include "common.h"
#include "engine.h"

#define LOGGER config_.logger
#include "fabric/messages/connect.h"
#include "fabric/messages/connect_response.h"
#include "fabric/messages/node_info.h"
#include "fabric/messages/subscribe_info.h"

#include <algorithm>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace moq::fabric {

    PeerSession::PeerSession(bool is_inbound,
                             const Config& cfg,
                             const NodeInfo& node_info,
                             std::string host,
                             uint16_t port,
                             Engine& manager)
      : peer_host_(std::move(host))
      , peer_port_(port)
      , config_(cfg)
      , node_info_(node_info)
      , manager_(manager)
      , is_inbound_(is_inbound)
    {
        controL_msg_buffer_.reserve(kControlMessageBufferSize);

        SPDLOG_LOGGER_DEBUG(LOGGER, "Starting peer session");
    }

    PeerSession::~PeerSession()
    {
        Disconnect();
        SPDLOG_LOGGER_DEBUG(LOGGER, "Removing peer session with {0}:{1}", peer_host_, peer_port_);
    }

    void PeerSession::Disconnect()
    {
        std::shared_ptr<QuicConnection> connection;
        {
            std::lock_guard lock(connection_mutex_);
            connection = std::move(connection_);
        }
        if (connection) {
            Release(std::move(connection));
        }
    }

    void PeerSession::Release(std::shared_ptr<QuicConnection> connection)
    {
        connection->SetHandlers({});
        connection->Close();
        // A dial owns its packet loop. Stop it before this session, and the engine it calls, go away.
        // Accepted sessions share the server loop, which the engine stops after every session is closed.
        if (!is_inbound_) {
            // A delegate called from this dial's own loop cannot join it. The engine stops it later.
            if (connection->OnLoopThread()) {
                manager_.StopLater(std::move(connection));
            } else {
                connection->StopEndpoint();
            }
        }
    }

    bool PeerSession::OnLoopThread() const
    {
        const auto connection = Connection();
        return connection && connection->OnLoopThread();
    }

    std::shared_ptr<QuicConnection> PeerSession::Connection() const
    {
        std::lock_guard lock(connection_mutex_);
        return connection_;
    }

    std::shared_ptr<QuicConnection> PeerSession::UsableConnection() const
    {
        return connection_closed_ ? nullptr : Connection();
    }

    QuicConnection::Handlers PeerSession::Handlers()
    {
        // The session owns the connection, so the connection's handlers hold only a weak reference back to the
        // session. A strong capture would form a cycle that keeps both alive until Disconnect() clears the
        // handlers, which leaks any session that is dropped without an explicit Disconnect().
        std::weak_ptr<PeerSession> weak = weak_from_this();
        QuicConnection::Handlers handlers;
        handlers.on_ready = [weak] {
            if (auto self = weak.lock()) {
                self->OnReady();
            }
        };
        handlers.on_closed = [weak](uint64_t peer_error) {
            if (auto self = weak.lock()) {
                if (peer_error == kAlpnMismatch) {
                    SPDLOG_LOGGER_WARN(
                      self->config_.logger, "Peer conn_id {} does not support ALPN {}", self->GetSessionId(), kAlpn);
                }
                self->OnTransportClosed();
            }
        };
        handlers.on_stream = [weak](uint64_t stream_id, bool bidirectional, std::vector<uint8_t> data, bool fin) {
            if (auto self = weak.lock()) {
                self->OnStream(stream_id, bidirectional, std::move(data), fin);
            }
        };
        handlers.on_datagram = [weak](std::vector<uint8_t> data) {
            if (auto self = weak.lock()) {
                self->OnDatagram(std::move(data));
            }
        };
        handlers.on_stream_closed = [weak](uint64_t stream_id, StreamClose how) {
            if (auto self = weak.lock()) {
                self->OnStreamClosed(stream_id, how);
            }
        };
        return handlers;
    }

    PeerSession::StatusValue PeerSession::Status()
    {
        return status_;
    }

    PeerSnapshot PeerSession::Snapshot()
    {
        const auto connection = Connection();
        if (connection) {
            metrics_.srtt_us = connection->RttUs();
        }

        PeerSnapshot peer;
        peer.session_id = connection ? connection->Id() : 0;
        peer.origin = is_inbound_ ? PeerOrigin::kAccepted : PeerOrigin::kDialed;
        switch (status_.load()) {
            case StatusValue::kConnecting:
                peer.status = PeerLinkStatus::kConnecting;
                break;
            case StatusValue::kConnected:
                peer.status = PeerLinkStatus::kConnected;
                break;
            case StatusValue::kDisconnected:
                peer.status = PeerLinkStatus::kDisconnected;
                break;
        }
        peer.host = peer_host_;
        peer.port = peer_port_;
        peer.identified = !remote_node_info_.contact.empty();
        if (peer.identified) {
            peer.node_id = remote_node_info_.id;
            peer.contact = remote_node_info_.contact;
            peer.node_type = remote_node_info_.type;
        }
        peer.srtt_us = metrics_.srtt_us;
        peer.metric = session_metric_.load();
        peer.node_metric = AdvertisedMetric();
        peer.connect_time_us = status_ == StatusValue::kConnected ? metrics_.connect_time_us : 0;
        peer.active_streams = OpenLocalStreams();
        return peer;
    }

    std::uint64_t PeerSession::OpenLocalStreams() const
    {
        const auto control = control_stream_open_.load() ? std::uint64_t{ 1 } : std::uint64_t{ 0 };
        return control + open_rx_streams_.load();
    }

    std::uint64_t PeerSession::AdvertisedMetric() const
    {
        const auto configured = session_metric_.load();
        if (configured > node_info_.metric) {
            return configured;
        }
        return node_info_.metric;
    }

    NodeInfo PeerSession::LocalNodeAdvertisement() const
    {
        auto info = node_info_;
        info.metric = AdvertisedMetric();
        info.path.clear();
        return info;
    }

    NodePathItem PeerSession::ForwardPathItem() const
    {
        return { node_info_.id, metrics_.srtt_us, AdvertisedMetric() };
    }

    void PeerSession::SetSessionMetric(std::uint64_t metric)
    {
        session_metric_.store(metric);
    }

    void PeerSession::MarkDisconnected()
    {
        status_ = StatusValue::kDisconnected;
        connection_closed_ = true;
        metrics_.connect_time_us = 0;
    }

    void PeerSession::NoteConnected()
    {
        if (metrics_.connect_time_us != 0) {
            return;
        }

        const auto now = std::chrono::system_clock::now().time_since_epoch();
        metrics_.connect_time_us =
          static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
    }

    void PeerSession::ClearLocalState()
    {
        sub_sns_.clear();
        peer_sns_.clear();
        node_channel_sns_.clear();
        pending_data_.clear();
        rx_stream_headers_.clear();
        rx_pending_.clear();
        controL_msg_buffer_.clear();
        {
            std::lock_guard lock(connection_mutex_);
            control_stream_.reset();
        }
        control_stream_open_.store(false);
        open_rx_streams_.store(0);
    }

    void PeerSession::ForgetIngress(PeerSessionId peer_session_id)
    {
        for (auto it = peer_sns_.begin(); it != peer_sns_.end();) {
            if (it->first.first == peer_session_id) {
                it = peer_sns_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void PeerSession::Connect()
    {
        status_ = StatusValue::kConnecting;
        remote_node_info_ = {};
        metrics_.connect_time_us = 0;

        if (is_inbound_) {
            status_ = StatusValue::kConnected;
            NoteConnected();
            return;
        }

        std::shared_ptr<QuicConnection> previous;
        {
            std::lock_guard lock(connection_mutex_);
            previous = std::move(connection_);
            control_stream_ = nullptr;
        }
        if (previous) {
            Release(std::move(previous));
        }
        connection_closed_ = false;
        control_stream_open_.store(false);
        open_rx_streams_.store(0);

        peer_sns_.clear();
        rx_stream_headers_.clear();
        rx_pending_.clear();

        std::shared_ptr<QuicConnection> connection;
        try {
            connection = QuicEndpoint::Dial(
              config_.tls_cert_filename, config_.tls_key_filename, peer_host_, peer_port_, Handlers());
        } catch (const std::exception& e) {
            SPDLOG_LOGGER_ERROR(LOGGER, "Failed to connect to peer {}:{} ({})", peer_host_, peer_port_, e.what());
            status_ = StatusValue::kDisconnected;
            return;
        }

        if (!connection) {
            SPDLOG_LOGGER_ERROR(LOGGER, "Failed to connect to peer {}:{}", peer_host_, peer_port_);
            status_ = StatusValue::kDisconnected;
            return;
        }

        AdoptConnection(connection);
        SPDLOG_LOGGER_DEBUG(LOGGER, "Created peer session {}", connection->Id());
    }

    void PeerSession::Begin()
    {
        if (const auto connection = Connection(); connection && !is_inbound_) {
            connection->Start();
        }
    }

    void PeerSession::SetConnection(std::shared_ptr<QuicConnection> connection)
    {
        AdoptConnection(std::move(connection));
    }

    void PeerSession::Attach(const std::shared_ptr<QuicConnection>& connection)
    {
        AdoptConnection(connection);
        connection->SetHandlers(Handlers());
    }

    void PeerSession::AdoptConnection(std::shared_ptr<QuicConnection> connection)
    {
        {
            std::lock_guard lock(report_mutex_);
            reported_ = Reported::kNone;
        }
        last_session_id_.store(connection->Id());
        std::lock_guard lock(connection_mutex_);
        connection_ = std::move(connection);
    }

    bool PeerSession::BecomeConnected()
    {
        auto expected = StatusValue::kConnecting;
        return status_.compare_exchange_strong(expected, StatusValue::kConnected);
    }

    void PeerSession::ReportUp()
    {
        const auto session_id = LastSessionId();
        {
            std::lock_guard lock(report_mutex_);
            if (reported_ != Reported::kNone) {
                return;
            }
            reported_ = Reported::kUp;
            up_reporting_ = true;
        }

        manager_.SessionChanged(session_id, StatusValue::kConnected, remote_node_info_);

        bool down = false;
        PeerSessionId down_id = 0;
        {
            std::lock_guard lock(report_mutex_);
            up_reporting_ = false;
            down = std::exchange(down_after_up_, false);
            down_id = down_after_up_id_;
        }
        if (down) {
            manager_.SessionChanged(down_id, StatusValue::kDisconnected, remote_node_info_);
        }
    }

    void PeerSession::ReportDown(PeerSessionId session_id)
    {
        {
            std::lock_guard lock(report_mutex_);
            if (reported_ == Reported::kDown) {
                return;
            }
            reported_ = Reported::kDown;
            if (up_reporting_) {
                down_after_up_ = true;
                down_after_up_id_ = session_id;
                return;
            }
        }
        manager_.SessionChanged(session_id, StatusValue::kDisconnected, remote_node_info_);
    }

    SubscribeNodeSetId PeerSession::NextSnsId()
    {
        // Zero means unset, so it is skipped when the counter wraps
        if (last_sns_id_ >= kMaxSnsId) {
            last_sns_id_ = 0;
        }

        return ++last_sns_id_;
    }

    std::pair<SubscribeNodeSetId, bool> PeerSession::AddPeerSnsSourceNode(PeerSessionId in_peer_session_id,
                                                                          SubscribeNodeSetId in_sns_id,
                                                                          NodeIdValueType sub_node_id,
                                                                          uint8_t priority)
    {
        auto [it, new_ingress] = peer_sns_.try_emplace({ in_peer_session_id, in_sns_id });
        auto& sns = it->second;

        if (it->second.id == 0) {
            it->second.id = NextSnsId();
            it->second.priority = priority;
        }

        auto [__, is_new] = sns.nodes.emplace(sub_node_id);

        if (is_new and node_info_.id != sub_node_id) {
            SendSns(sns, false);
        }

        return { it->second.id, is_new };
    }

    std::vector<NodeIdValueType> PeerSession::SubscribeSourceNodes(TrackKey track) const
    {
        const auto it = sub_sns_.find(track);
        if (it == sub_sns_.end()) {
            return {};
        }
        return { it->second.nodes.begin(), it->second.nodes.end() };
    }

    std::optional<SubscribeNodeSet> PeerSession::FindPeerSns(PeerSessionId in_peer_session_id,
                                                             SubscribeNodeSetId in_sns_id) const
    {
        const auto it = peer_sns_.find({ in_peer_session_id, in_sns_id });
        if (it == peer_sns_.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    std::pair<SubscribeNodeSetId, bool> PeerSession::AddSubscribeSourceNode(TrackKey track,
                                                                            NodeIdValueType sub_node_id,
                                                                            uint8_t priority)
    {
        auto [it, _] = sub_sns_.try_emplace(track);
        auto& sns = it->second;

        if (it->second.id == 0) {
            it->second.id = NextSnsId();
            it->second.priority = priority;
        }

        auto [__, is_new] = sns.nodes.emplace(sub_node_id);

        // A node that is already in the set still needs a refresh. The next hop may have
        // drained this egress while an older subgroup finishes, and it will not accept the
        // next subgroup until it hears that the subscriber is current again.
        SendSns(sns, false);

        return { it->second.id, is_new };
    }

    SubscribeNodeSetId PeerSession::AddNodeChannelSns(NodeIdValueType node_id, uint8_t priority)
    {
        auto [it, _] = node_channel_sns_.try_emplace(node_id);
        auto& sns = it->second;

        if (sns.id == 0) {
            sns.id = NextSnsId();
            sns.priority = priority;
            sns.nodes.emplace(node_id);
        }

        SendSns(sns, false);
        return sns.id;
    }

    void PeerSession::RemoveNodeChannelSns(NodeIdValueType node_id)
    {
        const auto it = node_channel_sns_.find(node_id);
        if (it == node_channel_sns_.end()) {
            return;
        }

        SendSns(it->second, true);
        node_channel_sns_.erase(it);
    }

    std::optional<uint64_t> PeerSession::StreamSentOffset(const std::shared_ptr<QuicStream>& stream) const
    {
        const auto connection = UsableConnection();
        if (!connection || stream == nullptr) {
            return std::nullopt;
        }
        return connection->StreamSentOffset(stream->id);
    }

    std::pair<bool, bool> PeerSession::RemoveSubscribeSourceNode(TrackKey track, NodeIdValueType sub_node_id)
    {
        bool node_removed{ false };
        bool sns_removed{ false };

        auto it = sub_sns_.find(track);
        if (it != sub_sns_.end()) {
            auto& sns = it->second;

            node_removed = sns.nodes.erase(sub_node_id) > 0;

            if (node_removed && sns.nodes.empty()) {
                sns_removed = true;

                SendSns(sns, true);

                sub_sns_.erase(it);
            } else if (node_removed) {
                // The same SNS id is updated so in-flight streams stay valid and new streams
                // follow the reduced set.
                SendSns(sns, false);
            }
        }

        return { node_removed, sns_removed };
    }

    std::pair<bool, bool> PeerSession::RemovePeerSnsSourceNode(PeerSessionId in_peer_session_id,
                                                               SubscribeNodeSetId in_sns_id,
                                                               NodeIdValueType sub_node_id)
    {
        bool node_removed{ false };
        bool sns_removed{ false };

        auto it = peer_sns_.find({ in_peer_session_id, in_sns_id });
        if (it != peer_sns_.end()) {
            auto& sns = it->second;

            if (sub_node_id == 0) { // Remove all
                SendSns(sns, true);
                peer_sns_.erase(it);
            }

            else { // Remove one
                node_removed = sns.nodes.erase(sub_node_id) > 0;

                if (node_removed && sns.nodes.empty()) {
                    sns_removed = true;

                    SendSns(sns, true);

                    peer_sns_.erase(it);
                } else if (node_removed) {
                    SendSns(sns, false);
                }
            }
        }

        return { node_removed, sns_removed };
    }

    std::shared_ptr<QuicStream> PeerSession::CreateStream(uint8_t priority) const
    {
        const auto connection = UsableConnection();
        return connection ? connection->OpenUnidirectional(priority) : nullptr;
    }

    void PeerSession::OnConnectionThread(std::function<void()> fn) const
    {
        if (const auto connection = UsableConnection()) {
            connection->Invoke(std::move(fn));
        }
    }

    void PeerSession::Defer(std::function<void()> fn) const
    {
        if (const auto connection = UsableConnection()) {
            connection->Post(std::move(fn));
        }
    }

    bool PeerSession::ReceivingOn(SubscribeNodeSetId sns_id) const
    {
        return std::any_of(rx_stream_headers_.begin(), rx_stream_headers_.end(), [sns_id](const auto& stream) {
            return stream.second.sns_id == sns_id;
        });
    }

    void PeerSession::CloseStream(const std::shared_ptr<QuicStream>& stream, StreamClose flag)
    {
        const auto connection = UsableConnection();
        if (!connection || stream == nullptr) {
            return;
        }

        switch (flag) {
            case StreamClose::kFin:
                connection->Send(stream->id, {}, true);
                break;
            case StreamClose::kReset:
                connection->Reset(stream->id);
                break;
            case StreamClose::kStopSending:
                connection->StopSending(stream->id);
                break;
        }
    }

    void PeerSession::FinishStream(const std::shared_ptr<QuicStream>& stream)
    {
        if (stream == nullptr) {
            return;
        }

        // picoquic queues the FIN behind bytes already given to add_to_stream.
        if (status_ == StatusValue::kConnected && IsUsable()) {
            SendFlags eflags;
            eflags.reliable = true;
            eflags.close_stream = true;
            SendData(0, config_.object_ttl_ms, stream, eflags, std::make_shared<std::vector<uint8_t>>());
            return;
        }

        CloseStream(stream, StreamClose::kFin);
    }

    void PeerSession::SendData(uint8_t priority,
                               uint32_t ttl,
                               const std::shared_ptr<QuicStream>& stream,
                               const SendFlags& eflags,
                               std::shared_ptr<const std::vector<uint8_t>> data)
    {
        (void)priority;
        (void)ttl;

        if (status_ != StatusValue::kConnected)
            return;
        const auto connection = UsableConnection();
        if (!connection)
            return;

        if (!eflags.reliable) {
            connection->SendDatagram(*data);
            return;
        }

        if (stream == nullptr) {
            return;
        }

        connection->Send(stream->id, *data, eflags.close_stream);
    }

    void PeerSession::SendControl(std::vector<uint8_t> msg) const
    {
        std::shared_ptr<QuicConnection> connection;
        std::shared_ptr<QuicStream> control;
        {
            std::lock_guard lock(connection_mutex_);
            connection = connection_;
            control = control_stream_;
        }
        if (!connection || connection_closed_ || control == nullptr) {
            SPDLOG_LOGGER_DEBUG(
              LOGGER, "No control stream for peer conn_id {}, dropping control message", GetSessionId());
            return;
        }

        connection->Send(control->id, msg, false);
    }

    void PeerSession::SendSns(const SubscribeNodeSet& sns, bool withdraw) const
    {
        if (status_ != StatusValue::kConnected || !IsUsable())
            return;

        SPDLOG_LOGGER_DEBUG(LOGGER, "Sending SNS id: {} set size: {} withdraw: {}", sns.id, sns.nodes.size(), withdraw);

        SendControl(sns.Serialize(true, withdraw));
    }

    void PeerSession::SendAnnounceInfo(const AnnounceInfo& announce_info, bool withdraw)
    {
        if (status_ != StatusValue::kConnected || !IsUsable())
            return;
        SPDLOG_LOGGER_DEBUG(LOGGER,
                            "Sending announce info id: {} source_node_id: {} withdraw: {}",
                            announce_info.track.fullname_hash,
                            announce_info.track.source_node_id,
                            withdraw);

        SendControl(announce_info.Serialize(true, withdraw));
    }

    void PeerSession::SendSubscribeInfo(SubscribeInfo& subscribe_info, bool withdraw, bool advance_seq) const
    {
        if (status_ != StatusValue::kConnected || !IsUsable())
            return;
        SPDLOG_LOGGER_DEBUG(
          LOGGER,
          "Sending subscribe fullname: {} source_node_id: {} withdraw: {} priority: {} new_group: {}",
          subscribe_info.details.track_hash.track_fullname_hash,
          NodeId().Value(subscribe_info.track.source_node_id),
          withdraw,
          subscribe_info.details.priority,
          subscribe_info.details.new_group_request_id.has_value() ? *subscribe_info.details.new_group_request_id : -1);

        const bool is_origin = advance_seq && node_info_.id == subscribe_info.track.source_node_id;
        SendControl(subscribe_info.Serialize(true, withdraw, is_origin));
    }

    void PeerSession::SendNodeInfo(const NodeInfo& node_info, bool withdraw) const
    {
        if (status_ != StatusValue::kConnected || !IsUsable())
            return;
        SPDLOG_LOGGER_DEBUG(LOGGER, "Sending node info id: {}", NodeId().Value(node_info.id));

        SendControl(node_info.Serialize(true, withdraw));
    }

    void PeerSession::SendConnect()
    {
        fabric::Connect connect;
        connect.mode = PeerMode::kBoth;
        connect.node_info = LocalNodeAdvertisement();

        peer_sns_.clear();

        SPDLOG_LOGGER_DEBUG(LOGGER, "Sending connect length: {}", connect.Serialize().size());

        SendControl(connect.Serialize());
    }

    void PeerSession::SendConnectOk() const
    {
        ConnectResponse connect_resp;
        connect_resp.error = ProtocolError::kNoError;
        connect_resp.node_info = LocalNodeAdvertisement();
        SPDLOG_LOGGER_DEBUG(LOGGER, "Sending connect ok length: {}", connect_resp.Serialize().size());

        SendControl(connect_resp.Serialize());
    }

    void PeerSession::Reject()
    {
        controL_msg_buffer_.clear();

        // Close() releases the connection, which picoquic uses until the stream callback returns.
        // Close() also detaches the picoquic callback. This task reports the close in its place.
        Defer([self = shared_from_this(), connection = Connection()] {
            if (self->Connection() != connection || !self->IsUsable()) {
                return;
            }
            connection->Close();
            self->OnTransportClosed();
        });
    }

    void PeerSession::ProcessControlMessage()
    try {
        if (controL_msg_buffer_.size() >= kCommonHeadersSize) {
            auto cursor_it = controL_msg_buffer_.begin();
            auto bytes = std::span<uint8_t>{ cursor_it, cursor_it + kCommonHeadersSize };
            cursor_it += kCommonHeadersSize;

            auto version = bytes.front();
            auto type = ValueOf<uint16_t>({ bytes.begin() + 1, bytes.begin() + 3 });
            const std::size_t data_len = ValueOf<uint32_t>({ bytes.begin() + 3, bytes.begin() + 7 });
            if (data_len > kMaxControlMessageSize) {
                SPDLOG_LOGGER_WARN(config_.logger,
                                   "Dropping peer: control message of {} bytes exceeds the limit of {}",
                                   data_len,
                                   kMaxControlMessageSize);
                Reject();
                return;
            }

            if (controL_msg_buffer_.size() - kCommonHeadersSize >= data_len) {
                // A delegate called from here can retire this session, which clears the buffer.
                std::vector<uint8_t> message(cursor_it, cursor_it + data_len);
                controL_msg_buffer_.erase(controL_msg_buffer_.begin(), cursor_it + data_len);
                auto msg_bytes = std::span{ message };

                // Control Message
                switch (static_cast<MsgType>(type)) {
                    case MsgType::kConnect: {
                        fabric::Connect connect(msg_bytes);
                        SPDLOG_LOGGER_DEBUG(config_.logger,
                                            "Connect from id: {} contact: {} mode: {} version: {}",
                                            NodeId().Value(connect.node_info.id),
                                            connect.node_info.contact,
                                            static_cast<int>(connect.mode),
                                            static_cast<int>(version));
                        remote_node_info_ = connect.node_info;

                        const bool became_connected = BecomeConnected();
                        if (became_connected) {
                            NoteConnected();
                        }

                        manager_.NodeReceived(GetSessionId(), connect.node_info, false);
                        if (became_connected) {
                            ReportUp();
                        }
                        if (!IsUsable()) {
                            return;
                        }

                        SendConnectOk();

                        manager_.ForwardingBaseSyncPeer(*this);
                        break;
                    }

                    case MsgType::kConnectResponse: {
                        ConnectResponse connect_resp(msg_bytes);

                        if (connect_resp.error == ProtocolError::kNoError) {
                            remote_node_info_ = *connect_resp.node_info;

                            // Connected before node and subscribe sync so the better-path SNS can be
                            // sent on this session. Sending it while still connecting drops it.
                            const bool became_connected = BecomeConnected();
                            if (became_connected) {
                                NoteConnected();
                            }

                            manager_.NodeReceived(GetSessionId(), *connect_resp.node_info, false);
                            if (became_connected) {
                                ReportUp();
                            }
                            if (!IsUsable()) {
                                return;
                            }
                            manager_.ForwardingBaseSyncPeer(*this);
                        } else {
                            SPDLOG_LOGGER_WARN(config_.logger,
                                               "Connect error response from error: {}",
                                               static_cast<int>(connect_resp.error));
                            Reject();
                            return;
                        }
                        break;
                    }

                    case MsgType::kSubscribeNodeSetAdvertised: {
                        SubscribeNodeSet sns(msg_bytes, false);

                        if (config_.debug) {
                            std::ostringstream sns_nodes;
                            for (const auto& node : sns.nodes) {
                                sns_nodes << NodeId().Value(node) << ", ";
                            }

                            SPDLOG_LOGGER_DEBUG(LOGGER, "SNS received id: {} nodes: {}", sns.id, sns_nodes.str());
                        }

                        manager_.SnsReceived(*this, sns, false);
                        break;
                    }

                    case MsgType::kSubscribeNodeSetWithdrawn: {
                        SubscribeNodeSet sns(msg_bytes, true);
                        SPDLOG_LOGGER_DEBUG(LOGGER, "SNS withdrawn received id: {}", sns.id);
                        manager_.SnsReceived(*this, sns, true);
                        break;
                    }

                    case MsgType::kNodeInfoAdvertise: {
                        NodeInfo node_info(msg_bytes);
                        manager_.NodeReceived(GetSessionId(), node_info, false);
                        break;
                    }

                    case MsgType::kNodeInfoWithdrawn: {
                        NodeInfo node_info(msg_bytes);
                        manager_.NodeReceived(GetSessionId(), node_info, true);
                        break;
                    }

                    case MsgType::kSubscribeInfoAdvertised: {
                        SubscribeInfo subscribe_info(msg_bytes);
                        manager_.SubscribeInfoReceived(GetSessionId(), subscribe_info, false);
                        break;
                    }

                    case MsgType::kSubscribeInfoWithdrawn: {
                        SubscribeInfo subscribe_info(msg_bytes);
                        manager_.SubscribeInfoReceived(GetSessionId(), subscribe_info, true);
                        break;
                    }

                    case MsgType::kAnnounceInfoAdvertised: {
                        AnnounceInfo announce_info(msg_bytes);
                        manager_.AnnounceInfoReceived(GetSessionId(), announce_info, false);
                        break;
                    }

                    case MsgType::kAnnounceInfoWithdrawn: {
                        AnnounceInfo announce_info(msg_bytes);
                        manager_.AnnounceInfoReceived(GetSessionId(), announce_info, true);
                        break;
                    }

                    default: {
                        SPDLOG_LOGGER_DEBUG(config_.logger, "Invalid message type {}", static_cast<int>(type));
                    }
                }
            }
        }
    } catch (const std::exception& e) {
        // The next message boundary is unknown, so the rest of the stream cannot be parsed.
        SPDLOG_LOGGER_WARN(config_.logger, "Dropping peer: unable to parse control message: {}", e.what());
        Reject();
    }

    bool PeerSession::ProcessReceivedData(std::uint64_t stream_id, std::shared_ptr<const std::vector<uint8_t>> data)
    {
        // TODO(tievens): Update to not buffer when node type is Via

        const SendFlags eflags{ .reliable = true, .close_stream = false };

        const auto header_it = rx_stream_headers_.find(stream_id);

        // NEW STREAM - parse start of stream headers
        if (header_it == rx_stream_headers_.end()) {
            if (data->empty() || data->size() < data->front()) {
                SPDLOG_LOGGER_DEBUG(
                  LOGGER,
                  "Received new data object stream id: {}, not enough bytes yet to read headers {} > {}",
                  stream_id,
                  data->empty() ? 0 : data->front(),
                  data->size());
                return false; // Not enough bytes to parse the headers, wait till more arrives
            }

            const auto hdr_len = data->front();

            DataHeader parsed;
            try {
                parsed.Deserialize(*data);
            } catch (const std::exception& e) {
                SPDLOG_LOGGER_WARN(LOGGER, "Dropping peer: stream {} has a malformed header: {}", stream_id, e.what());
                Reject();
                return false;
            }
            // The forwarding path rewrites the sns_id in place, which only a new stream header and a
            // node channel header carry.
            if (parsed.type != DataType::kNewStream && !IsChannelType(parsed.type)) {
                SPDLOG_LOGGER_WARN(LOGGER,
                                   "Dropping peer: stream {} starts with header type {}",
                                   stream_id,
                                   static_cast<int>(parsed.type));
                Reject();
                return false;
            }

            auto& data_header = rx_stream_headers_[stream_id];
            data_header = parsed;

            // Pipeline forward to other peers.
            manager_.ForwardPeerData(GetSessionId(), true, stream_id, data_header, data, hdr_len, eflags);

            return true;
        }

        // Pipeline forward to other peers. Not all data may have been popped, so only forward popped data
        manager_.ForwardPeerData(GetSessionId(), false, stream_id, header_it->second, data, 0, eflags);

        return true;
    }

    void PeerSession::StashPending(PendingData data)
    {
        const auto sns_id = data.header.sns_id;
        pending_data_[sns_id].push_back(std::move(data));
    }

    std::vector<PeerSession::PendingData> PeerSession::TakePending(SubscribeNodeSetId sns_id)
    {
        std::vector<PendingData> pending;
        if (auto it = pending_data_.find(sns_id); it != pending_data_.end()) {
            pending = std::move(it->second);
            pending_data_.erase(it);
        }
        return pending;
    }

    void PeerSession::OnReady()
    {
        const auto connection = Connection();
        const auto conn_id = GetSessionId();
        metrics_.srtt_us = connection ? connection->RttUs() : 0;

        if (is_inbound_) {
            SPDLOG_LOGGER_DEBUG(LOGGER, "Peer conn_id {0} is ready", conn_id);
            if (BecomeConnected()) {
                NoteConnected();
                ReportUp();
            }
            return;
        }

        SPDLOG_LOGGER_DEBUG(LOGGER, "Peer conn_id {0} is ready, sending connect message", conn_id);
        const auto control = connection ? connection->OpenBidirectional(0) : nullptr;
        if (control) {
            {
                std::lock_guard lock(connection_mutex_);
                control_stream_ = control;
            }
            control_stream_open_.store(true);
        }
        SendConnect();
    }

    void PeerSession::OnTransportClosed()
    {
        if (connection_closed_.exchange(true)) {
            return;
        }
        status_ = StatusValue::kDisconnected;
        metrics_.connect_time_us = 0;
        const auto session_id = LastSessionId();
        SPDLOG_LOGGER_DEBUG(LOGGER, "Peer conn_id {0} is disconnected", session_id);
        ReportDown(session_id);
        if (is_inbound_) {
            manager_.PeerConnectionClosed(session_id);
        }

        // Handlers hold only a weak_ptr, and PeerConnectionClosed drops the map entry
        // before this callback returns to picoquic. A posted keep-alive is released
        // from the packet loop's Drain(), after that callback has returned. Destroying
        // the session here would free the connection while picoquic can still call it.
        if (const auto connection = Connection()) {
            auto keep = shared_from_this();
            connection->Post([keep]() mutable { keep.reset(); });
        }
    }

    void PeerSession::OnStream(uint64_t stream_id, bool bidirectional, std::vector<uint8_t> data, bool fin)
    {
        (void)fin;
        if (!IsUsable()) {
            return;
        }

        if (bidirectional) {
            auto control = std::make_shared<QuicStream>();
            control->id = stream_id;
            control->bidirectional = true;
            {
                std::lock_guard lock(connection_mutex_);
                control_stream_ = std::move(control);
            }
            control_stream_open_.store(true);

            if (!data.empty()) {
                controL_msg_buffer_.insert(controL_msg_buffer_.end(), data.begin(), data.end());
            }
            for (;;) {
                const auto buffered = controL_msg_buffer_.size();
                ProcessControlMessage();
                if (controL_msg_buffer_.size() == buffered) {
                    break;
                }
            }
            return;
        }

        std::shared_ptr<std::vector<uint8_t>> payload;
        if (!rx_stream_headers_.contains(stream_id) && !rx_pending_.contains(stream_id)) {
            open_rx_streams_.fetch_add(1);
        }
        if (!rx_stream_headers_.contains(stream_id)) {
            auto& pending = rx_pending_[stream_id];
            pending.insert(pending.end(), data.begin(), data.end());
            if (pending.empty() || pending.size() < pending.front()) {
                return;
            }
            payload = std::make_shared<std::vector<uint8_t>>(std::move(pending));
            rx_pending_.erase(stream_id);
        } else if (!data.empty()) {
            payload = std::make_shared<std::vector<uint8_t>>(std::move(data));
        }

        if (payload && !payload->empty()) {
            ProcessReceivedData(stream_id, std::move(payload));
        }
    }

    void PeerSession::OnDatagram(std::vector<uint8_t> bytes)
    {
        const SendFlags eflags{ .reliable = false, .close_stream = false };

        if (!IsUsable() || bytes.empty()) {
            return;
        }

        auto data = std::make_shared<std::vector<uint8_t>>(std::move(bytes));
        DataHeader data_header;
        try {
            data_header.Deserialize(*data);
        } catch (const std::exception& e) {
            SPDLOG_LOGGER_WARN(LOGGER, "Dropping malformed datagram: {}", e.what());
            return;
        }
        if (data_header.type != DataType::kDatagram) {
            SPDLOG_LOGGER_WARN(LOGGER, "Dropping datagram with header type {}", static_cast<int>(data_header.type));
            return;
        }
        manager_.ForwardPeerData(GetSessionId(), false, 0, data_header, data, data_header.header_len, eflags);

        SPDLOG_LOGGER_TRACE(LOGGER,
                            "Received dgram sns_id: {} track_full_name: {} data size: {}",
                            data_header.sns_id,
                            data_header.track_full_name_hash,
                            data->size());
    }

    void PeerSession::OnStreamClosed(uint64_t stream_id, StreamClose flag)
    {
        const auto conn_id = GetSessionId();
        const bool had_pending = rx_pending_.erase(stream_id) != 0;

        bool control_closed = false;
        {
            std::lock_guard lock(connection_mutex_);
            if (control_stream_ != nullptr && control_stream_->id == stream_id) {
                control_stream_ = nullptr;
                control_closed = true;
            }
        }
        if (control_closed) {
            control_stream_open_.store(false);
        }

        bool had_header = false;
        if (const auto header_it = rx_stream_headers_.find(stream_id); header_it != rx_stream_headers_.end()) {
            had_header = true;
            const auto& data_header = header_it->second;

            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Peer stream closed conn_id {} stream id: {} flag: {} track fullname hash: {}",
                                conn_id,
                                stream_id,
                                static_cast<int>(flag),
                                data_header.track_full_name_hash);
            manager_.CloseStream(conn_id, data_header.sns_id, stream_id, flag, IsChannelType(data_header.type));

            const auto sns_id = data_header.sns_id;
            rx_stream_headers_.erase(header_it);
            if (!ReceivingOn(sns_id)) {
                manager_.SnsUnused(conn_id, sns_id);
            }

        } else if (flag == StreamClose::kStopSending && !had_pending) {
            // A stream this node opened. The peer no longer wants its bytes.
            manager_.EgressStopped(conn_id, stream_id);

        } else if (!had_pending) {
            SPDLOG_LOGGER_DEBUG(LOGGER,
                                "Peer conn_id {} stream id: {} flag: {} closed without having existing state",
                                conn_id,
                                stream_id,
                                static_cast<int>(flag));
        }

        if ((had_pending || had_header) && open_rx_streams_.load() > 0) {
            open_rx_streams_.fetch_sub(1);
        }
    }

}