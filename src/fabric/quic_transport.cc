// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include "quic_transport.h"

#include <picoquic_bbr.h>
#include <picosocks.h>
// An installed picoquic does not ship its internal header. Without it the sent offset is unknown.
#if __has_include(<picoquic_internal.h>)
#include <picoquic_internal.h>
#define MOQ_FABRIC_HAVE_PICOQUIC_INTERNAL 1
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <random>
#include <stdexcept>

extern "C" void
picoquic_init_transport_parameters(picoquic_tp_t* tp);

namespace moq::fabric {
    namespace {
        // Longer than the integration tests wait for a fallback subgroup. A quiet
        // Windows socket must not idle the via out before that send is drained.
        constexpr uint64_t kIdleTimeoutMs = 20000;
        constexpr uint64_t kKeepAliveUs = 1000000;
        thread_local bool tls_in_packet_loop = false;

        bool IsBidirectional(uint64_t stream_id)
        {
            return (stream_id & PICOQUIC_STREAM_ID_UNIDIR) == 0;
        }

        // One counter for every endpoint. A relay that dials and accepts otherwise numbers both
        // connections from 1, and the engine treats that number as the session id.
        std::uint64_t NextConnectionId()
        {
            static std::atomic<std::uint64_t> next{ 1 };
            return next.fetch_add(1, std::memory_order_relaxed);
        }

        void ApplyTransportParameters(picoquic_quic_t* quic)
        {
            picoquic_tp_t tp;
            picoquic_init_transport_parameters(&tp);
            tp.max_datagram_frame_size = 1280;
            tp.max_idle_timeout = kIdleTimeoutMs;
            tp.max_ack_delay = 100000;
            tp.min_ack_delay = 1000;
            if (tp.initial_max_stream_data_uni == 0) {
                tp.initial_max_stream_data_uni = 1u << 20;
                tp.initial_max_stream_data_bidi_local = 1u << 20;
                tp.initial_max_stream_data_bidi_remote = 1u << 20;
                tp.initial_max_data = 16u << 20;
            }
            if (tp.initial_max_streams_uni < 512) {
                tp.initial_max_streams_bidi = 2048;
                tp.initial_max_streams_uni = 4096;
            }
            picoquic_set_default_tp(quic, &tp);
        }
    }

    QuicConnection::QuicConnection(std::shared_ptr<QuicEndpoint> endpoint, picoquic_cnx_t* cnx, uint64_t id)
      : endpoint_(std::move(endpoint))
      , cnx_(cnx)
      , id_(id)
    {
    }

    void QuicConnection::SetHandlers(Handlers handlers)
    {
        std::lock_guard lock(handler_mutex_);
        handlers_ = std::move(handlers);
    }

    void QuicConnection::Run(std::function<void()> fn)
    {
        endpoint_->Run(std::move(fn));
    }

    std::pair<std::string, uint16_t> QuicConnection::PeerAddress() const
    {
        std::pair<std::string, uint16_t> result{ "", 0 };
        auto self = const_cast<QuicConnection*>(this);
        self->Run([this, &result] {
            if (cnx_ == nullptr) {
                return;
            }
            struct sockaddr* addr = nullptr;
            picoquic_get_peer_addr(cnx_, &addr);
            if (addr == nullptr) {
                return;
            }
            char text[INET6_ADDRSTRLEN] = {};
            if (addr->sa_family == AF_INET) {
                const auto* in = reinterpret_cast<sockaddr_in*>(addr);
                inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text));
                result = { text, ntohs(in->sin_port) };
            } else if (addr->sa_family == AF_INET6) {
                const auto* in6 = reinterpret_cast<sockaddr_in6*>(addr);
                inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof(text));
                result = { text, ntohs(in6->sin6_port) };
            }
        });
        return result;
    }

    uint64_t QuicConnection::RttUs() const
    {
        if (tls_in_packet_loop && !endpoint_->OnNetworkThread()) {
            return last_rtt_us_.load();
        }
        uint64_t rtt = 0;
        auto self = const_cast<QuicConnection*>(this);
        self->Run([this, &rtt] {
            if (cnx_ != nullptr) {
                rtt = picoquic_get_rtt(cnx_);
            }
        });
        last_rtt_us_.store(rtt);
        return rtt;
    }

    std::shared_ptr<QuicStream> QuicConnection::OpenBidirectional(uint8_t priority)
    {
        auto stream = std::make_shared<QuicStream>();
        stream->bidirectional = true;
        stream->id = UINT64_MAX;
        Run([this, stream, priority] {
            if (cnx_ == nullptr || closing_) {
                return;
            }
            stream->id = picoquic_get_next_local_stream_id(cnx_, 0);
            picoquic_set_stream_priority(cnx_, stream->id, priority);
        });
        if (stream->id == UINT64_MAX) {
            return nullptr;
        }
        return stream;
    }

    std::shared_ptr<QuicStream> QuicConnection::OpenUnidirectional(uint8_t priority)
    {
        auto stream = std::make_shared<QuicStream>();
        stream->id = UINT64_MAX;
        Run([this, stream, priority] {
            if (cnx_ == nullptr || closing_) {
                return;
            }
            stream->id = picoquic_get_next_local_stream_id(cnx_, 1);
            picoquic_set_stream_priority(cnx_, stream->id, priority);
        });
        if (stream->id == UINT64_MAX) {
            return nullptr;
        }
        return stream;
    }

    void QuicConnection::Post(std::function<void()> fn)
    {
        if (!endpoint_ || !endpoint_->active_) {
            return;
        }
        endpoint_->Post(std::move(fn));
    }

    void QuicConnection::Invoke(std::function<void()> fn)
    {
        if (!endpoint_ || !endpoint_->active_) {
            return;
        }
        if (endpoint_->OnNetworkThread()) {
            fn();
            return;
        }
        // This thread is inside some other connection's packet loop. Post and return. Waiting
        // for the target loop deadlocks when that loop is also waiting to open a stream here.
        if (tls_in_packet_loop) {
            endpoint_->Post(std::move(fn));
            return;
        }
        Run(std::move(fn));
    }

    void QuicConnection::Dispatch(std::function<void()> fn)
    {
        if (!endpoint_ || !endpoint_->active_) {
            return;
        }
        if (endpoint_->OnNetworkThread()) {
            fn();
            return;
        }
        endpoint_->Post(std::move(fn));
    }

    void QuicConnection::Send(uint64_t stream_id, std::span<const uint8_t> data, bool fin)
    {
        std::vector<uint8_t> bytes(data.begin(), data.end());
        auto self = shared_from_this();
        Dispatch([self, stream_id, bytes = std::move(bytes), fin] {
            if (self->cnx_ == nullptr || self->closing_) {
                return;
            }
            picoquic_add_to_stream(
              self->cnx_, stream_id, bytes.empty() ? nullptr : bytes.data(), bytes.size(), fin ? 1 : 0);
        });
    }

    void QuicConnection::SendDatagram(std::span<const uint8_t> data)
    {
        std::vector<uint8_t> bytes(data.begin(), data.end());
        auto self = shared_from_this();
        Dispatch([self, bytes = std::move(bytes)] {
            if (self->cnx_ == nullptr || self->closing_ || bytes.empty()) {
                return;
            }
            picoquic_queue_datagram_frame(self->cnx_, bytes.size(), bytes.data());
        });
    }

    void QuicConnection::Reset(uint64_t stream_id)
    {
        auto self = shared_from_this();
        Dispatch([self, stream_id] {
            if (self->cnx_ != nullptr && !self->closing_) {
                picoquic_reset_stream(self->cnx_, stream_id, 0);
            }
        });
    }

    void QuicConnection::StopSending(uint64_t stream_id)
    {
        auto self = shared_from_this();
        Dispatch([self, stream_id] {
            if (self->cnx_ != nullptr && !self->closing_) {
                picoquic_stop_sending(self->cnx_, stream_id, 0);
            }
        });
    }

    bool QuicConnection::StreamSentOffsetSupported()
    {
#ifdef MOQ_FABRIC_HAVE_PICOQUIC_INTERNAL
        return true;
#else
        return false;
#endif
    }

    std::optional<uint64_t> QuicConnection::StreamSentOffset(uint64_t stream_id)
    {
#ifndef MOQ_FABRIC_HAVE_PICOQUIC_INTERNAL
        (void)stream_id;
        return std::nullopt;
#else
        auto read = [](QuicConnection& connection, uint64_t id) -> std::optional<uint64_t> {
            if (connection.cnx_ == nullptr || connection.closing_) {
                return std::nullopt;
            }
            // picoquic has no public accessor for this. The stream head is in picoquic_internal.h.
            if (const auto* stream = picoquic_find_stream(connection.cnx_, id); stream != nullptr) {
                return stream->sent_offset;
            }
            return std::nullopt;
        };

        if (!endpoint_ || !endpoint_->active_) {
            return std::nullopt;
        }
        if (endpoint_->OnNetworkThread()) {
            return read(*this, stream_id);
        }

        struct Result
        {
            std::mutex mutex;
            std::condition_variable cv;
            bool done{ false };
            std::optional<uint64_t> sent;
        };
        auto result = std::make_shared<Result>();
        endpoint_->Post([self = shared_from_this(), stream_id, result, read] {
            const auto sent = read(*self, stream_id);
            std::lock_guard lock(result->mutex);
            result->sent = sent;
            result->done = true;
            result->cv.notify_one();
        });

        // A loop that is shutting down never runs the task, so the wait is bounded.
        std::unique_lock lock(result->mutex);
        if (!result->cv.wait_for(lock, std::chrono::milliseconds(100), [&] { return result->done; })) {
            return std::nullopt;
        }
        return result->sent;
#endif
    }

    void QuicConnection::Start()
    {
        Run([this] {
            if (cnx_ != nullptr && !closing_) {
                picoquic_start_client_cnx(cnx_);
            }
        });
    }

    struct QuicConnection::CloseFlush
    {
        std::mutex mutex;
        std::condition_variable cv;
        bool done{ false };
        // The turn that leaves disconnecting has written the datagram. Stay up for one
        // more turn so the socket close cannot discard it.
        bool extra{ false };
        std::shared_ptr<QuicConnection> self;
    };

    namespace {
        bool CloseDatagramPending(picoquic_state_enum state)
        {
            return state == picoquic_state_disconnecting || state == picoquic_state_handshake_failure ||
                   state == picoquic_state_handshake_failure_resend;
        }
    }

    void QuicConnection::WatchCloseSend(const std::shared_ptr<CloseFlush>& flush)
    {
        auto signal = [](const std::shared_ptr<CloseFlush>& flush) {
            std::lock_guard lock(flush->mutex);
            flush->done = true;
            flush->cv.notify_one();
        };
        if (!endpoint_) {
            signal(flush);
            return;
        }
        endpoint_->AfterNextSend([flush, signal] {
            auto self = flush->self;
            if (!self || !self->endpoint_ || self->cnx_ == nullptr) {
                signal(flush);
                return;
            }
            // picoquic can delete a server connection on the turn after it disconnects.
            if (flush->extra) {
                self->cnx_ = nullptr;
                signal(flush);
                return;
            }
            // picoquic_close stamps the wake time with a later clock than the one this
            // turn's send already sampled, so that send skips the datagram and leaves
            // the connection disconnecting. Windows timers make that gap visible.
            // Wait for a later turn, whose clock is past the wake time.
            if (CloseDatagramPending(picoquic_get_cnx_state(self->cnx_))) {
                self->endpoint_->Post([] {});
                self->WatchCloseSend(flush);
                return;
            }
            flush->extra = true;
            self->endpoint_->Post([] {});
            self->WatchCloseSend(flush);
        });
    }

    void QuicConnection::Close()
    {
        if (!endpoint_) {
            return;
        }

        // picoquic_close only moves the connection to disconnecting. The loop writes
        // that datagram on a later turn, after its send clock catches the wake time.
        // Disconnect joins the loop as soon as Close returns. Joining before the write
        // drops the datagram, and the peer stays up until the idle timeout.
        auto flush = std::make_shared<CloseFlush>();
        const bool inline_close = endpoint_->OnNetworkThread();
        bool armed = false;

        Run([this, flush, inline_close, &armed] {
            if (cnx_ == nullptr || closing_) {
                return;
            }
            closing_ = true;
            picoquic_set_callback(cnx_, nullptr, nullptr);
            picoquic_close(cnx_, 0);
            // Waiting here deadlocks: this thread is the one that would run after_send.
            if (inline_close) {
                cnx_ = nullptr;
                return;
            }
            armed = true;
            flush->self = shared_from_this();
            WatchCloseSend(flush);
        });

        if (armed) {
            std::unique_lock lock(flush->mutex);
            const bool sent =
              flush->cv.wait_for(lock, std::chrono::milliseconds(200), [&] { return flush->done; });
            if (!sent) {
                lock.unlock();
                Run([this] { cnx_ = nullptr; });
            }
        }
        endpoint_->Release(id_);
    }

    void QuicConnection::StopEndpoint()
    {
        if (!endpoint_) {
            return;
        }
        endpoint_->Shutdown();
    }

    bool QuicConnection::OnLoopThread() const
    {
        return endpoint_ && endpoint_->OnNetworkThread();
    }

    int QuicConnection::Callback(picoquic_cnx_t*,
                                 uint64_t stream_id,
                                 uint8_t* bytes,
                                 size_t length,
                                 picoquic_call_back_event_t event,
                                 void* callback_ctx,
                                 void*)
    {
        tls_in_packet_loop = true;
        auto* self = static_cast<QuicConnection*>(callback_ctx);
        if (self == nullptr || self->closing_) {
            return 0;
        }
        // An exception must not unwind through picoquic's C frames. A non-zero return reports an error.
        try {
            return self->OnEvent(stream_id, bytes, length, event);
        } catch (...) {
            return -1;
        }
    }

    int QuicConnection::OnEvent(uint64_t stream_id, uint8_t* bytes, size_t length, picoquic_call_back_event_t event)
    {
        Handlers handlers;
        {
            std::lock_guard lock(handler_mutex_);
            handlers = handlers_;
        }

        switch (event) {
            case picoquic_callback_ready:
                if (handlers.on_ready) {
                    handlers.on_ready();
                }
                break;
            case picoquic_callback_stream_data:
            case picoquic_callback_stream_fin:
                if (handlers.on_stream && (length > 0 || event == picoquic_callback_stream_fin)) {
                    std::vector<uint8_t> data;
                    if (bytes != nullptr && length > 0) {
                        data.assign(bytes, bytes + length);
                    }
                    handlers.on_stream(
                      stream_id, IsBidirectional(stream_id), std::move(data), event == picoquic_callback_stream_fin);
                }
                if (event == picoquic_callback_stream_fin && handlers.on_stream_closed) {
                    handlers.on_stream_closed(stream_id, StreamClose::kFin);
                }
                break;
            case picoquic_callback_datagram:
                if (handlers.on_datagram && bytes != nullptr && length > 0) {
                    handlers.on_datagram(std::vector<uint8_t>(bytes, bytes + length));
                }
                break;
            case picoquic_callback_stream_reset:
                if (handlers.on_stream_closed) {
                    handlers.on_stream_closed(stream_id, StreamClose::kReset);
                }
                break;
            case picoquic_callback_stop_sending:
                if (handlers.on_stream_closed) {
                    handlers.on_stream_closed(stream_id, StreamClose::kStopSending);
                }
                break;
            case picoquic_callback_close:
            case picoquic_callback_application_close:
            case picoquic_callback_stateless_reset:
                if (!closed_notified_) {
                    closed_notified_ = true;
                    closing_ = true;
                    // Drop our callback before the session can release this object.
                    // picoquic reports application close while the connection is still
                    // in the context, then reports close again when it deletes it.
                    uint64_t peer_error = 0;
                    if (cnx_ != nullptr) {
                        peer_error = picoquic_get_remote_error(cnx_);
                        picoquic_set_callback(cnx_, nullptr, nullptr);
                        cnx_ = nullptr;
                    }
                    auto self = shared_from_this();
                    if (handlers.on_closed) {
                        handlers.on_closed(peer_error);
                    }
                    if (endpoint_) {
                        endpoint_->Release(id_);
                    }
                    (void)self;
                }
                break;
            default:
                break;
        }
        return 0;
    }

    QuicEndpoint::QuicEndpoint(std::string cert_file,
                               std::string key_file,
                               uint16_t port,
                               bool server,
                               AcceptFn on_accept,
                               const std::string& alpn)
      : cert_file_(std::move(cert_file))
      , key_file_(std::move(key_file))
      , port_(port)
      , server_(server)
      , on_accept_(std::move(on_accept))
    {
        uint8_t reset_seed[PICOQUIC_RESET_SECRET_SIZE];
        std::random_device random;
        for (auto& byte : reset_seed) {
            byte = static_cast<uint8_t>(random());
        }

        quic_ = picoquic_create(server_ ? 100 : 4,
                                cert_file_.empty() ? nullptr : cert_file_.c_str(),
                                key_file_.empty() ? nullptr : key_file_.c_str(),
                                nullptr,
                                alpn.c_str(),
                                server_ ? &QuicEndpoint::ServerCallback : nullptr,
                                server_ ? this : nullptr,
                                nullptr,
                                nullptr,
                                reset_seed,
                                picoquic_current_time(),
                                nullptr,
                                nullptr,
                                nullptr,
                                0);
        if (quic_ == nullptr) {
            throw std::runtime_error("Failed to create picoquic context; check the certificate and key files");
        }

        // No trust anchor is configured. picoquic then leaves peer-certificate checks disabled, which
        // is how relays with distinct certificates can peer. The local certificate is still loaded
        // from the path above and presented as this node's identity. TLS stays inside picoquic.
        picoquic_set_client_authentication(quic_, 0);

        picoquic_set_default_congestion_algorithm(quic_, picoquic_bbr_algorithm);
        picoquic_set_default_idle_timeout(quic_, kIdleTimeoutMs);
        picoquic_set_default_priority(quic_, 2);
        picoquic_set_default_datagram_priority(quic_, 1);
        ApplyTransportParameters(quic_);
        active_ = true;
    }

    std::shared_ptr<QuicEndpoint> QuicEndpoint::Listen(const std::string& cert_file,
                                                       const std::string& key_file,
                                                       uint16_t port,
                                                       AcceptFn on_accept,
                                                       const std::string& alpn)
    {
        auto endpoint = std::shared_ptr<QuicEndpoint>(
          new QuicEndpoint(cert_file, key_file, port, true, std::move(on_accept), alpn), &QuicEndpoint::Destroy);
        endpoint->StartThread();
        return endpoint;
    }

    void QuicEndpoint::Destroy(QuicEndpoint* endpoint)
    {
        if (endpoint->OnNetworkThread()) {
            std::thread([endpoint] { delete endpoint; }).detach();
            return;
        }
        delete endpoint;
    }

    void QuicEndpoint::StartThread()
    {
        loop_params_ = {};
        loop_params_.local_port = port_;
        loop_params_.local_af = AF_UNSPEC;

        int loop_ret = 0;
        auto* thread =
          picoquic_start_network_thread(quic_, &loop_params_, &QuicEndpoint::LoopCallback, this, &loop_ret);
        if (thread == nullptr) {
            throw std::runtime_error("Failed to start the picoquic network thread");
        }
        {
            std::lock_guard lock(queue_mutex_);
            thread_ = thread;
        }

        // The ready callback publishes the loop's thread id. picoquic reports a failed bind only in
        // return_code, which the loop writes as it exits.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        std::unique_lock lock(ready_mutex_);
        while (!ready_ && thread->return_code == 0 && std::chrono::steady_clock::now() < deadline) {
            ready_cv_.wait_for(lock, std::chrono::milliseconds(1));
        }
        if (!ready_ || thread->return_code != 0) {
            throw std::runtime_error("picoquic network thread failed to bind");
        }
    }

    QuicEndpoint::~QuicEndpoint()
    {
        Shutdown();
    }

    void QuicEndpoint::Shutdown()
    {
        if (OnNetworkThread()) {
            if (auto self = weak_from_this().lock()) {
                std::thread([self] { self->Shutdown(); }).detach();
            }
            return;
        }

        std::lock_guard shutdown(shutdown_mutex_);

        picoquic_network_thread_ctx_t* thread = nullptr;
        {
            std::lock_guard lock(queue_mutex_);
            active_ = false;
            thread = std::exchange(thread_, nullptr);
        }
        if (thread != nullptr) {
            picoquic_delete_network_thread(thread);
        }
        if (quic_ != nullptr) {
            picoquic_free(quic_);
            quic_ = nullptr;
        }

        // Work and hooks the loop did not run can hold a connection, and the connection holds this
        // endpoint. Destroy them outside the lock: a destructor can reach this endpoint again.
        std::vector<std::function<void()>> unrun;
        std::vector<std::function<void()>> hooks;
        std::vector<std::function<void()>> deferred_hooks;
        {
            std::lock_guard lock(queue_mutex_);
            unrun.swap(queue_);
            hooks.swap(after_send_);
            deferred_hooks.swap(after_send_deferred_);
        }

        std::vector<std::pair<uint64_t, std::shared_ptr<QuicConnection>>> connections;
        {
            std::lock_guard lock(connections_mutex_);
            connections.swap(connections_);
        }
        for (auto& [id, connection] : connections) {
            (void)id;
            if (connection) {
                connection->cnx_ = nullptr;
                connection->closing_ = true;
            }
        }
    }

    void QuicEndpoint::Post(std::function<void()> fn)
    {
        std::unique_lock lock(queue_mutex_);
        if (!active_) {
            lock.unlock();
            return;
        }
        queue_.push_back(std::move(fn));
        if (thread_ != nullptr) {
            picoquic_wake_up_network_thread(thread_);
        }
    }

    void QuicEndpoint::Drain()
    {
        std::vector<std::function<void()>> batch;
        {
            std::lock_guard lock(queue_mutex_);
            batch.swap(queue_);
        }
        for (auto& fn : batch) {
            fn();
        }
    }

    bool QuicEndpoint::Posted()
    {
        std::lock_guard lock(queue_mutex_);
        return !queue_.empty();
    }

    void QuicEndpoint::AfterNextSend(std::function<void()> fn)
    {
        std::lock_guard lock(queue_mutex_);
        if (in_after_send_) {
            after_send_deferred_.push_back(std::move(fn));
        }
        else {
            after_send_.push_back(std::move(fn));
        }
    }

    void QuicEndpoint::DeliverAfterSend()
    {
        std::vector<std::function<void()>> hooks;
        {
            std::lock_guard lock(queue_mutex_);
            hooks.swap(after_send_);
        }
        for (auto& hook : hooks) {
            hook();
        }
        std::lock_guard lock(queue_mutex_);
        in_after_send_ = false;
        after_send_.insert(after_send_.end(),
                           std::make_move_iterator(after_send_deferred_.begin()),
                           std::make_move_iterator(after_send_deferred_.end()));
        after_send_deferred_.clear();
    }

    void QuicEndpoint::Run(std::function<void()> fn)
    {
        if (!active_) {
            return;
        }
        if (OnNetworkThread()) {
            fn();
            return;
        }

        // fn can refer to the caller's stack. Once it starts, the caller waits for it to finish.
        enum class State
        {
            kQueued,
            kRunning,
            kDone,
            kCancelled,
        };
        struct Task
        {
            std::mutex mutex;
            std::condition_variable cv;
            State state{ State::kQueued };
        };
        auto task = std::make_shared<Task>();
        Post([task, &fn] {
            {
                std::lock_guard lock(task->mutex);
                if (task->state == State::kCancelled) {
                    return;
                }
                task->state = State::kRunning;
            }
            fn();
            std::lock_guard lock(task->mutex);
            task->state = State::kDone;
            task->cv.notify_one();
        });

        // Shutdown does not signal this task, so check active_ between short waits.
        std::unique_lock lock(task->mutex);
        while (task->state != State::kDone) {
            if (task->state == State::kQueued && !active_) {
                task->state = State::kCancelled;
                return;
            }
            task->cv.wait_for(lock, std::chrono::milliseconds(10));
        }
    }

    void QuicEndpoint::Release(uint64_t id)
    {
        std::lock_guard lock(connections_mutex_);
        std::erase_if(connections_, [&](const auto& item) { return item.first == id; });
    }

    std::shared_ptr<QuicConnection> QuicEndpoint::Adopt(picoquic_cnx_t* cnx)
    {
        std::shared_ptr<QuicConnection> connection;
        {
            std::lock_guard lock(connections_mutex_);
            for (const auto& [id, existing] : connections_) {
                (void)id;
                if (existing && existing->cnx_ == cnx) {
                    return nullptr;
                }
            }
            connection = std::shared_ptr<QuicConnection>(new QuicConnection(shared_from_this(), cnx, NextConnectionId()));
            connections_.emplace_back(connection->Id(), connection);
        }

        picoquic_set_callback(cnx, &QuicConnection::Callback, connection.get());
        picoquic_enable_keep_alive(cnx, kKeepAliveUs);
        picoquic_set_feedback_loss_notification(cnx, 1);
        if (on_accept_) {
            on_accept_(connection);
        }
        return connection;
    }

    int QuicEndpoint::ServerCallback(picoquic_cnx_t* cnx,
                                     uint64_t,
                                     uint8_t*,
                                     size_t,
                                     picoquic_call_back_event_t event,
                                     void* callback_ctx,
                                     void*)
    {
        tls_in_packet_loop = true;
        auto* endpoint = static_cast<QuicEndpoint*>(callback_ctx);
        if (endpoint == nullptr) {
            return 0;
        }
        if (event == picoquic_callback_almost_ready || event == picoquic_callback_ready) {
            if (auto created = endpoint->Adopt(cnx); created && event == picoquic_callback_ready) {
                created->OnEvent(0, nullptr, 0, picoquic_callback_ready);
            }
        }
        return 0;
    }

    int QuicEndpoint::LoopCallback(picoquic_quic_t*,
                                   picoquic_packet_loop_cb_enum cb_mode,
                                   void* callback_ctx,
                                   void* callback_arg)
    {
        tls_in_packet_loop = true;
        auto* endpoint = static_cast<QuicEndpoint*>(callback_ctx);
        if (endpoint == nullptr) {
            return 0;
        }
        if (cb_mode == picoquic_packet_loop_ready) {
            endpoint->network_thread_id_.store(std::this_thread::get_id(), std::memory_order_release);
            {
                std::lock_guard lock(endpoint->ready_mutex_);
                endpoint->ready_ = true;
            }
            endpoint->ready_cv_.notify_all();
            // Poll this queue before each wait. A posted send then runs even when the
            // Windows wait returns a socket event instead of the wake event.
            if (callback_arg != nullptr) {
                static_cast<picoquic_packet_loop_options_t*>(callback_arg)->do_time_check = 1;
            }
            return 0;
        }

        if (cb_mode == picoquic_packet_loop_wake_up || cb_mode == picoquic_packet_loop_after_receive ||
            cb_mode == picoquic_packet_loop_after_send || cb_mode == picoquic_packet_loop_time_check) {
            if (cb_mode == picoquic_packet_loop_after_send) {
                // Set before Drain, so a close queued from this callback waits for the
                // send on the next turn. This turn's datagrams are already written.
                std::lock_guard lock(endpoint->queue_mutex_);
                endpoint->in_after_send_ = true;
            }
            endpoint->Drain();
            if (cb_mode == picoquic_packet_loop_after_send) {
                endpoint->DeliverAfterSend();
            }
            if (cb_mode == picoquic_packet_loop_time_check && callback_arg != nullptr && endpoint->Posted()) {
                static_cast<packet_loop_time_check_arg_t*>(callback_arg)->delta_t = 0;
            }
        }
        return 0;
    }

    std::shared_ptr<QuicConnection> QuicEndpoint::Dial(const std::string& cert_file,
                                                       const std::string& key_file,
                                                       const std::string& host,
                                                       uint16_t port,
                                                       QuicConnection::Handlers handlers,
                                                       const std::string& alpn)
    {
        auto endpoint = std::shared_ptr<QuicEndpoint>(new QuicEndpoint(cert_file, key_file, 0, false, {}, alpn),
                                                      &QuicEndpoint::Destroy);
        endpoint->StartThread();

        sockaddr_storage address{};
        int is_name = 0;
        if (picoquic_get_server_address(host.c_str(), port, &address, &is_name) != 0 || address.ss_family == 0) {
            throw std::runtime_error("Failed to resolve peer " + host);
        }
        const char* sni = is_name ? host.c_str() : "localhost";

        std::shared_ptr<QuicConnection> connection;

        endpoint->Run([&] {
            picoquic_cnx_t* cnx = picoquic_create_cnx(endpoint->quic_,
                                                      picoquic_null_connection_id,
                                                      picoquic_null_connection_id,
                                                      reinterpret_cast<struct sockaddr*>(&address),
                                                      picoquic_current_time(),
                                                      0,
                                                      sni,
                                                      alpn.c_str(),
                                                      1);
            if (cnx == nullptr) {
                return;
            }

            connection = std::shared_ptr<QuicConnection>(new QuicConnection(endpoint, cnx, NextConnectionId()));
            {
                std::lock_guard lock(endpoint->connections_mutex_);
                endpoint->connections_.emplace_back(connection->Id(), connection);
            }

            connection->SetHandlers(handlers);
            picoquic_set_callback(cnx, &QuicConnection::Callback, connection.get());
            picoquic_enable_keep_alive(cnx, kKeepAliveUs);
            picoquic_set_feedback_loss_notification(cnx, 1);
        });

        return connection;
    }

} // namespace moq::fabric
