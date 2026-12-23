// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// picoquic pulls in Winsock. Without this, windows.h defines min and max macros
// and breaks std::min, std::max, and numeric_limits::max().
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif

#include <picoquic.h>
#include <picoquic_packet_loop.h>

namespace moq::fabric {

    /// The number goes up by one with each wire-breaking change. It is not a release version.
    constexpr char kAlpn[] = "moq-fabric-02";
    /// The peer closes with the TLS alert no_application_protocol when its ALPN differs.
    constexpr uint64_t kAlpnMismatch = PICOQUIC_TRANSPORT_CRYPTO_ERROR(120);

    enum class StreamClose : uint8_t
    {
        kFin = 0,
        kReset,
        kStopSending,
    };

    struct SendFlags
    {
        bool reliable{ false };
        bool close_stream{ false };
    };

    struct QuicStream
    {
        uint64_t id{ 0 };
        bool bidirectional{ false };
    };

    class QuicEndpoint;

    /**
     * @brief One QUIC connection
     *
     * @details picoquic calls run on the endpoint network thread. Methods called from other threads
     *      are posted there.
     */
    class QuicConnection : public std::enable_shared_from_this<QuicConnection>
    {
      public:
        struct Handlers
        {
            std::function<void()> on_ready;
            std::function<void(uint64_t peer_error)> on_closed;
            std::function<void(uint64_t stream_id, bool bidirectional, std::vector<uint8_t> data, bool fin)> on_stream;
            std::function<void(std::vector<uint8_t> data)> on_datagram;
            std::function<void(uint64_t stream_id, StreamClose how)> on_stream_closed;
        };

        uint64_t Id() const { return id_; }
        std::pair<std::string, uint16_t> PeerAddress() const;
        /// Smoothed RTT. Another packet thread gets the last value read instead of waiting, because
        /// two packet threads waiting on each other deadlock.
        uint64_t RttUs() const;

        void SetHandlers(Handlers handlers);
        /// Run fn on this connection's packet thread. Another packet thread queues fn and returns.
        /// Waiting there deadlocks when two sessions forward a new stream to each other.
        void Invoke(std::function<void()> fn);
        /// Queue fn on this connection's packet thread and return. Used to retry work that is
        /// already running on that thread; Invoke would run it inline and recurse.
        void Post(std::function<void()> fn);
        std::shared_ptr<QuicStream> OpenBidirectional(uint8_t priority);
        std::shared_ptr<QuicStream> OpenUnidirectional(uint8_t priority);
        void Send(uint64_t stream_id, std::span<const uint8_t> data, bool fin);
        void SendDatagram(std::span<const uint8_t> data);
        void Reset(uint64_t stream_id);
        void StopSending(uint64_t stream_id);
        /// Stream bytes transmitted at least once. Waits up to 100 ms for the packet thread.
        /// Empty when picoquic no longer holds the stream or that wait times out.
        std::optional<uint64_t> StreamSentOffset(uint64_t stream_id);
        /// False when built against a picoquic without picoquic_internal.h. StreamSentOffset is then always empty.
        static bool StreamSentOffsetSupported();
        void Close();
        // Join this connection's packet loop. Client dials own the loop; the server loop is shared.
        void StopEndpoint();
        /// True on the packet thread of this connection's endpoint.
        bool OnLoopThread() const;
        void Start();

      private:
        friend class QuicEndpoint;

        QuicConnection(std::shared_ptr<QuicEndpoint> endpoint, picoquic_cnx_t* cnx, uint64_t id);

        static int Callback(picoquic_cnx_t* cnx,
                            uint64_t stream_id,
                            uint8_t* bytes,
                            size_t length,
                            picoquic_call_back_event_t event,
                            void* callback_ctx,
                            void* stream_ctx);

        int OnEvent(uint64_t stream_id, uint8_t* bytes, size_t length, picoquic_call_back_event_t event);
        void Run(std::function<void()> fn);
        // Armed from Close(). Runs on the packet thread after each send until the close
        // datagram has been written, then once more so the socket stays open for that write.
        struct CloseFlush;
        void WatchCloseSend(const std::shared_ptr<CloseFlush>& flush);
        // Runs inline on this connection's network thread. Otherwise queues the work and returns.
        // Waiting here deadlocks when two relays forward to each other from their QUIC callbacks.
        void Dispatch(std::function<void()> fn);

        std::shared_ptr<QuicEndpoint> endpoint_;
        picoquic_cnx_t* cnx_{ nullptr };
        uint64_t id_{ 0 };
        Handlers handlers_;
        bool closing_{ false };
        bool closed_notified_{ false };
        mutable std::atomic<uint64_t> last_rtt_us_{ 0 };
        mutable std::mutex handler_mutex_;
    };

    /**
     * @brief picoquic instance and its packet loop
     *
     * @details A server endpoint accepts many connections. A client endpoint dials one peer.
     *      Certificate and key are file paths. They are never embedded.
     */
    class QuicEndpoint : public std::enable_shared_from_this<QuicEndpoint>
    {
      public:
        using AcceptFn = std::function<void(const std::shared_ptr<QuicConnection>&)>;

        static std::shared_ptr<QuicEndpoint> Listen(const std::string& cert_file,
                                                    const std::string& key_file,
                                                    uint16_t port,
                                                    AcceptFn on_accept,
                                                    const std::string& alpn = kAlpn);

        static std::shared_ptr<QuicConnection> Dial(const std::string& cert_file,
                                                    const std::string& key_file,
                                                    const std::string& host,
                                                    uint16_t port,
                                                    QuicConnection::Handlers handlers,
                                                    const std::string& alpn = kAlpn);

        /// Stop the packet loop and free picoquic. Called on the loop's own thread, it returns at once and
        /// another thread stops the loop, since a thread cannot join itself.
        void Shutdown();
        ~QuicEndpoint();

        bool OnNetworkThread() const
        {
            return std::this_thread::get_id() == network_thread_id_.load(std::memory_order_acquire);
        }

      private:
        friend class QuicConnection;

        QuicEndpoint(std::string cert_file,
                     std::string key_file,
                     uint16_t port,
                     bool server,
                     AcceptFn on_accept,
                     const std::string& alpn);

        /// Deleter for every endpoint. The last reference can drop on the endpoint's own packet thread,
        /// and the destructor joins that thread.
        static void Destroy(QuicEndpoint* endpoint);
        void StartThread();
        void Drain();
        bool Posted();
        /// Queue fn for the packet loop. fn is dropped once Shutdown has started.
        void Post(std::function<void()> fn);
        /// Run fn on the packet loop and wait for it. Returns without running fn when the loop stops
        /// before fn starts.
        void Run(std::function<void()> fn);
        // fn runs on the packet thread once the loop has finished the send that follows
        // this call. A call made from after_send waits for the send after that one:
        // picoquic_close only schedules the datagram, and that callback is already
        // past the send.
        void AfterNextSend(std::function<void()> fn);
        void DeliverAfterSend();
        std::shared_ptr<QuicConnection> Adopt(picoquic_cnx_t* cnx);
        void Release(uint64_t id);

        static int LoopCallback(picoquic_quic_t* quic,
                                picoquic_packet_loop_cb_enum cb_mode,
                                void* callback_ctx,
                                void* callback_argv);
        static int ServerCallback(picoquic_cnx_t* cnx,
                                  uint64_t stream_id,
                                  uint8_t* bytes,
                                  size_t length,
                                  picoquic_call_back_event_t event,
                                  void* callback_ctx,
                                  void* stream_ctx);

        std::string cert_file_;
        std::string key_file_;
        uint16_t port_{ 0 };
        bool server_{ false };
        AcceptFn on_accept_;

        picoquic_quic_t* quic_{ nullptr };
        picoquic_packet_loop_param_t loop_params_{};
        std::atomic<std::thread::id> network_thread_id_{};

        std::mutex ready_mutex_;
        std::condition_variable ready_cv_;
        bool ready_{ false };

        /// Serializes Shutdown. Not held by Post, so the loop can keep draining while Shutdown joins it.
        std::mutex shutdown_mutex_;

        /// Guards queue_, the after-send hooks, thread_ and the writes to active_. Post wakes the loop
        /// while holding it, so Shutdown cannot free the thread context during the wake.
        std::mutex queue_mutex_;
        picoquic_network_thread_ctx_t* thread_{ nullptr };
        std::atomic<bool> active_{ false };
        std::vector<std::function<void()>> queue_;
        bool in_after_send_{ false };
        std::vector<std::function<void()>> after_send_;
        std::vector<std::function<void()>> after_send_deferred_;
        std::mutex connections_mutex_;
        std::vector<std::pair<uint64_t, std::shared_ptr<QuicConnection>>> connections_;
    };

} // namespace moq::fabric
