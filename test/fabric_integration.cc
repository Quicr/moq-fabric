// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

// Relays in one process, over the real QUIC transport. No MoQ session is opened.
//
// Each test generates a short-lived certificate instead of embedding one. The certificate is
// self-signed on P-256 with SHA-256, valid for this run only, and removed with its private key
// when the test ends. It is for this test process, not for production.

#include <doctest/doctest.h>

#include "fabric/engine.h"
#include <moq/fabric/peer_manager.h>

#include "fabric/messages/connect.h"
#include "fabric/messages/connect_response.h"
#include "fabric/quic_transport.h"

#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#endif
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

    using namespace moq::fabric;

    constexpr auto kWait = std::chrono::seconds(10);

    // --- ephemeral test certificate -----------------------------------------
    // No credential material is stored in the source tree. OpenSSL generates a P-256 key with its
    // CSPRNG, the certificate is signed with SHA-256, and both files live in a private temp directory.

    struct FileBio
    {
        explicit FileBio(const std::filesystem::path& path, const char* mode)
          : bio(BIO_new_file(path.string().c_str(), mode))
        {
            if (bio == nullptr) {
                throw std::runtime_error("failed to open " + path.string());
            }
        }

        ~FileBio() { BIO_free(bio); }

        FileBio(const FileBio&) = delete;
        FileBio& operator=(const FileBio&) = delete;

        BIO* bio;
    };

    [[noreturn]] void FailOpenSsl(const std::string& what)
    {
        char buffer[256];
        ERR_error_string_n(ERR_get_error(), buffer, sizeof(buffer));
        throw std::runtime_error(what + ": " + buffer);
    }

    void VerifyGeneratedCertificate(X509* cert, EVP_PKEY* key)
    {
        // notBefore must be in the past and notAfter in the future. X509_cmp_time returns -1 when the
        // certificate time is earlier than now, and 1 when it is later.
        const int not_before = X509_cmp_time(X509_get0_notBefore(cert), nullptr);
        const int not_after = X509_cmp_time(X509_get0_notAfter(cert), nullptr);
        if (not_before != -1) {
            throw std::runtime_error("generated test certificate is not yet valid");
        }
        if (not_after != 1) {
            throw std::runtime_error("generated test certificate is already expired");
        }

        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> public_key(X509_get_pubkey(cert), &EVP_PKEY_free);
        if (!public_key || EVP_PKEY_get_base_id(public_key.get()) != EVP_PKEY_EC ||
            EVP_PKEY_get_bits(public_key.get()) < 256) {
            throw std::runtime_error("generated test certificate must use an ECDSA P-256 key or stronger");
        }

        if (X509_get_signature_nid(cert) != NID_ecdsa_with_SHA256) {
            throw std::runtime_error("generated test certificate must be signed with ecdsa-with-SHA256");
        }

        // Self-signed is intentional: the peering transport does not validate peer certificates, and this
        // material exists only for the test process.
        if (X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) != 0) {
            throw std::runtime_error("generated test certificate should be self-signed");
        }

        if (EVP_PKEY_eq(public_key.get(), key) != 1) {
            throw std::runtime_error("generated test certificate does not match its private key");
        }
    }

    class TestIdentity
    {
      public:
        TestIdentity()
        {
            std::random_device random;
            directory_ = std::filesystem::temp_directory_path() /
                         ("moq-fabric-it-" + std::to_string(random()) + "-" + std::to_string(random()));
            std::filesystem::create_directories(directory_);
            std::error_code ec;
            std::filesystem::permissions(directory_, std::filesystem::perms::owner_all, ec);

            cert_path_ = directory_ / "cert.pem";
            key_path_ = directory_ / "key.pem";

            std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"),
                                                                    &EVP_PKEY_free);
            if (!key) {
                FailOpenSsl("failed to generate a P-256 test key");
            }

            std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
            if (!cert) {
                FailOpenSsl("failed to allocate a test certificate");
            }

            if (X509_set_version(cert.get(), 2) != 1) {
                FailOpenSsl("failed to set the test certificate version");
            }
            if (ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) != 1) {
                FailOpenSsl("failed to set the test certificate serial");
            }

            X509_NAME* name = X509_get_subject_name(cert.get());
            const unsigned char common_name[] = "moq-fabric-test";
            if (X509_NAME_add_entry_by_txt(
                  name, "CN", MBSTRING_ASC, common_name, -1, -1, 0) != 1) {
                FailOpenSsl("failed to set the test certificate subject");
            }
            if (X509_set_issuer_name(cert.get(), name) != 1) {
                FailOpenSsl("failed to set the test certificate issuer");
            }

            // One hour of clock skew, then one day of validity. The key is thrown away with the temp directory.
            if (X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) == nullptr ||
                X509_gmtime_adj(X509_getm_notAfter(cert.get()), 24 * 3600) == nullptr) {
                FailOpenSsl("failed to set the test certificate validity");
            }
            if (X509_set_pubkey(cert.get(), key.get()) != 1) {
                FailOpenSsl("failed to set the test certificate public key");
            }
            if (X509_sign(cert.get(), key.get(), EVP_sha256()) == 0) {
                FailOpenSsl("failed to sign the test certificate");
            }

            {
                FileBio cert_out(cert_path_, "wb");
                if (PEM_write_bio_X509(cert_out.bio, cert.get()) != 1) {
                    FailOpenSsl("failed to write the test certificate");
                }
            }
            {
                FileBio key_out(key_path_, "wb");
                if (PEM_write_bio_PrivateKey(key_out.bio, key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
                    FailOpenSsl("failed to write the test private key");
                }
            }
            std::filesystem::permissions(
              key_path_, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);

            FileBio cert_in(cert_path_, "rb");
            std::unique_ptr<X509, decltype(&X509_free)> loaded(PEM_read_bio_X509(cert_in.bio, nullptr, nullptr, nullptr),
                                                               &X509_free);
            if (!loaded) {
                FailOpenSsl("failed to read back the test certificate");
            }
            VerifyGeneratedCertificate(loaded.get(), key.get());

            cert_string_ = cert_path_.string();
            key_string_ = key_path_.string();
        }

        ~TestIdentity()
        {
            std::error_code ec;
            std::filesystem::remove_all(directory_, ec);
        }

        TestIdentity(const TestIdentity&) = delete;
        TestIdentity& operator=(const TestIdentity&) = delete;

        const std::string& cert() const { return cert_string_; }
        const std::string& key() const { return key_string_; }

      private:
        std::filesystem::path directory_;
        std::filesystem::path cert_path_;
        std::filesystem::path key_path_;
        std::string cert_string_;
        std::string key_string_;
    };

    std::uint16_t EphemeralPort()
    {
#ifdef _WIN32
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
        const SOCKET fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd == INVALID_SOCKET) {
            throw std::runtime_error("failed to open a UDP socket for an ephemeral port");
        }
#else
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) {
            throw std::runtime_error("failed to open a UDP socket for an ephemeral port");
        }
#endif

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
#ifdef _WIN32
            ::closesocket(fd);
#else
            ::close(fd);
#endif
            throw std::runtime_error("failed to bind an ephemeral UDP port");
        }

        socklen_t length = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &length) != 0) {
#ifdef _WIN32
            ::closesocket(fd);
#else
            ::close(fd);
#endif
            throw std::runtime_error("failed to read an ephemeral UDP port");
        }

        const auto port = ntohs(addr.sin_port);
#ifdef _WIN32
        ::closesocket(fd);
#else
        ::close(fd);
#endif
        if (port == 0) {
            throw std::runtime_error("ephemeral UDP port was 0");
        }
        return port;
    }

    TrackName MakeTrack(std::string_view name_space, std::string_view track, std::uint64_t scope_id = 0)
    {
        TrackName name;
        name.name_space.push_back({ name_space.begin(), name_space.end() });
        name.name.assign(track.begin(), track.end());
        name.scope_id = ScopeId{ scope_id };
        return name;
    }

    // A bare hash converts to scope 0, so single-scope tests pass the hash alone.
    struct TrackId
    {
        TrackId(std::uint64_t hash)
          : hash(hash)
        {
        }

        TrackId(ScopeId scope, std::uint64_t hash)
          : scope(scope)
          , hash(hash)
        {
        }

        ScopeId scope;
        std::uint64_t hash{ 0 };

        friend std::strong_ordering operator<=>(const TrackId&, const TrackId&) = default;
    };

    TrackId IdOf(const TrackName& name)
    {
        return { name.scope_id, PeerManager::HashTrack(name) };
    }

    std::vector<uint8_t> Bytes(std::string_view text)
    {
        return { text.begin(), text.end() };
    }

    bool SameTrack(const TrackName& left, const TrackName& right)
    {
        return left.scope_id == right.scope_id && left.name == right.name && left.name_space == right.name_space;
    }

    std::string BytesAsText(const std::vector<uint8_t>& bytes)
    {
        return { bytes.begin(), bytes.end() };
    }

    class Relay
    {
      public:
        Relay(std::string node_id,
              NodeType type,
              std::vector<std::pair<std::string, uint16_t>> peers,
              const TestIdentity& identity,
              uint16_t port = 0)
          : port_(port != 0 ? port : EphemeralPort())
        {
            static std::atomic<int> logger_seq{ 0 };

            Config config;
            config.node_id = std::move(node_id);
            config.node_type = type;
            config.listen_port = port_;
            config.peers = std::move(peers);
            config.tls_cert_filename = identity.cert();
            config.tls_key_filename = identity.key();
            config.check_interval_ms = 2000;

            const auto logger_name = "itest-" + config.node_id + "-" + std::to_string(logger_seq.fetch_add(1));
            logger_ = spdlog::stdout_color_mt(logger_name);
            logger_->set_level(spdlog::level::info);
            logger_->flush_on(spdlog::level::info);
            config.logger = logger_;

            try {
                node_ = std::make_unique<PeerManager>(config);
            } catch (const std::exception& ex) {
                throw std::runtime_error("failed to start relay " + config.node_id + ": " + ex.what());
            }
            node_->SetDelegate(&app_);
            app_.peers = node_.get();
        }

        ~Relay()
        {
            if (node_) {
                node_->SetDelegate(nullptr);
            }
            node_.reset();
            if (logger_) {
                spdlog::drop(logger_->name());
            }
        }

        Relay(const Relay&) = delete;
        Relay& operator=(const Relay&) = delete;

        uint16_t port() const { return port_; }

        PeerManager& node() { return *node_; }

        /// Calls Subscribe from inside OnPeerTrack for every track a peer announces.
        void SubscribeFromCallback() { app_.subscribe_on_track = true; }

        /// Calls Peers() from inside OnPeerUp and OnPeerStreamClosed.
        void SnapshotFromCallback() { app_.snapshot_on_up = true; }

        /// Makes an admin call from inside the next OnPeerUp.
        void AdminFromNextPeerUp(std::function<PeerAdminResult(PeerManager&)> call)
        {
            std::lock_guard lock(app_.mu);
            app_.admin_on_up = std::move(call);
        }

        /// Result of the admin call made from OnPeerUp.
        std::optional<PeerAdminResult> AdminFromCallback()
        {
            std::lock_guard lock(app_.mu);
            return app_.admin_on_up_result;
        }

        int CallbackSnapshots()
        {
            std::lock_guard lock(app_.mu);
            return app_.callback_snapshots;
        }

        bool WaitStreamClosedSnapshot(std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.stream_closed_snapshots > 0; });
        }

        /// OnPeerDown calls that reported session id 0.
        int PeerDownsWithoutId()
        {
            std::lock_guard lock(app_.mu);
            return app_.peers_down_without_id;
        }

        /// Session ids reported by OnPeerUp and not yet by OnPeerDown.
        std::set<std::uint64_t> SessionsUp()
        {
            std::lock_guard lock(app_.mu);
            return app_.sessions_up;
        }

        bool WaitPeersUp(int target, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.peers_up >= target; });
        }

        bool WaitPeer(const std::function<bool(const PeerSnapshot&)>& pred, std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            do {
                for (const auto& peer : node_->Peers()) {
                    if (pred(peer)) {
                        return true;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            } while (std::chrono::steady_clock::now() < deadline);
            return false;
        }

        bool WaitConnectedTo(const std::string& contact, PeerOrigin origin, std::chrono::milliseconds timeout)
        {
            return WaitPeer(
              [&](const PeerSnapshot& peer) {
                  return peer.identified && peer.contact == contact && peer.origin == origin &&
                         peer.status == PeerLinkStatus::kConnected;
              },
              timeout);
        }

        void Publish(const TrackName& name, std::vector<uint8_t> payload)
        {
            {
                std::lock_guard lock(app_.mu);
                app_.published[IdOf(name)] = std::move(payload);
            }
            node_->Announce(name, Announcement::kTrack, Encoding::kMoqt18);
        }

        void PublishNamespace(const TrackName& name)
        {
            node_->Announce(name, Announcement::kNamespace, Encoding::kMoqt18);
        }

        void WithdrawNamespace(const TrackName& name) { node_->Withdraw(name, Announcement::kNamespace); }

        void Subscribe(const TrackName& name)
        {
            SubscribeParams params;
            params.priority = 10;
            params.delivery_timeout_ms = 1000;
            params.forward = 1;
            node_->Subscribe(name, params);
        }

        /// Runs inside OnPeerData, on the network thread of the session that delivered the object.
        void OnData(std::function<void(std::uint64_t track_hash)> hook)
        {
            std::lock_guard lock(app_.mu);
            app_.on_data = std::move(hook);
        }

        int PeersDown()
        {
            std::lock_guard lock(app_.mu);
            return app_.peers_down;
        }

        bool WaitPeersDown(int target, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.peers_down >= target; });
        }

        bool WaitTrack(const TrackName& name, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.HasTrack(name); });
        }

        bool HasNamespace(const TrackName& name)
        {
            std::lock_guard lock(app_.mu);
            return app_.HasNamespace(name);
        }

        bool WaitNamespace(const TrackName& name, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.HasNamespace(name); });
        }

        bool WaitNamespaceGone(const TrackName& name, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return !app_.HasNamespace(name); });
        }

        bool WaitPayload(TrackId track, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] { return app_.received.contains(track); });
        }

        std::vector<uint8_t> Payload(TrackId track)
        {
            std::lock_guard lock(app_.mu);
            return app_.received.at(track);
        }

        bool SawSubscribe(TrackId track)
        {
            std::lock_guard lock(app_.mu);
            return app_.subscribes.contains(track);
        }

        int SubscribeCount(TrackId track)
        {
            std::lock_guard lock(app_.mu);
            const auto it = app_.subscribes.find(track);
            return it == app_.subscribes.end() ? 0 : it->second;
        }

        bool WaitSubscribeCount(TrackId track, int minimum, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                const auto it = app_.subscribes.find(track);
                return it != app_.subscribes.end() && it->second >= minimum;
            });
        }

        std::size_t PayloadCount()
        {
            std::lock_guard lock(app_.mu);
            return app_.received.size();
        }

        PeerAdminResult Add(const std::string& host, uint16_t port, std::optional<std::uint64_t> metric = std::nullopt)
        {
            return node_->AddPeer(host, port, metric);
        }

        PeerAdminResult Remove(const std::string& host, uint16_t port) { return node_->RemovePeer(host, port); }

        PeerAdminResult Restart(const std::string& host, uint16_t port) { return node_->RestartPeer(host, port); }

        PeerAdminResult SetMetric(const std::string& host, uint16_t port, std::uint64_t metric)
        {
            return node_->SetPeerMetric(host, port, metric);
        }

        void Send(TrackId track, DataType type, std::uint64_t group_id, std::vector<uint8_t> payload)
        {
            auto bytes = std::make_shared<std::vector<uint8_t>>(std::move(payload));
            node_->SendData(track.scope, track.hash, 10, 1000, type, group_id, 0, std::move(bytes));
        }

        void EndGroup(TrackId track, std::uint64_t group_id)
        {
            node_->EndSubgroup(track.scope, track.hash, group_id, 0);
        }

        void Unsubscribe(TrackId track) { node_->Unsubscribe(track.scope, track.hash); }

        bool HasSubscribers(TrackId track) const { return node_->HasSubscribers(track.scope, track.hash); }

        /// Runs inside OnPeerSubscribe and OnPeerUnsubscribe. Set it before the peers connect.
        void OnSubscribeChange(std::function<void(bool subscribed)> hook)
        {
            app_.on_subscribe_change = std::move(hook);
        }

        std::uint64_t SubscribeTracks(const std::string& contact)
        {
            std::uint64_t count = 0;
            for (const auto& peer : node_->Peers()) {
                if (peer.identified && peer.contact == contact && peer.status == PeerLinkStatus::kConnected) {
                    count += peer.subscribe_tracks;
                }
            }
            return count;
        }

        std::uint64_t Publishes(const std::string& contact)
        {
            std::uint64_t count = 0;
            for (const auto& peer : node_->Peers()) {
                if (peer.identified && peer.contact == contact && peer.status == PeerLinkStatus::kConnected) {
                    count += peer.publishes;
                }
            }
            return count;
        }

        bool WaitSubscribeTracks(const std::string& contact, std::uint64_t expected, std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (std::chrono::steady_clock::now() < deadline) {
                if (SubscribeTracks(contact) == expected) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return SubscribeTracks(contact) == expected;
        }

        bool WaitSubscribeTracksAtLeast(const std::string& contact,
                                        std::uint64_t minimum,
                                        std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (std::chrono::steady_clock::now() < deadline) {
                if (SubscribeTracks(contact) >= minimum) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return SubscribeTracks(contact) >= minimum;
        }

        bool WaitBothWays(const std::string& contact, std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (std::chrono::steady_clock::now() < deadline) {
                if (SubscribeTracks(contact) >= 1 && Publishes(contact) >= 1) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return SubscribeTracks(contact) >= 1 && Publishes(contact) >= 1;
        }

        bool HasIdentifiedPeer(const std::string& contact)
        {
            for (const auto& peer : node_->Peers()) {
                if (peer.identified && peer.contact == contact) {
                    return true;
                }
            }
            return false;
        }

        bool WaitIdentifiedPeer(const std::string& contact, std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (std::chrono::steady_clock::now() < deadline) {
                if (HasIdentifiedPeer(contact)) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return HasIdentifiedPeer(contact);
        }

        bool WaitBytes(TrackId track, std::string_view text, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                const auto it = app_.history.find(track);
                if (it == app_.history.end()) {
                    return false;
                }
                for (const auto& chunk : it->second) {
                    if (BytesAsText(chunk).find(text) != std::string::npos) {
                        return true;
                    }
                }
                return false;
            });
        }

        bool WaitByteCount(std::uint64_t track_hash, std::size_t minimum, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                std::size_t count = 0;
                for (const auto& chunk : app_.history[track_hash]) {
                    count += chunk.size();
                }
                return count >= minimum;
            });
        }

        bool WaitPublishes(const std::string& contact, std::uint64_t expected, std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (Publishes(contact) != expected && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return Publishes(contact) == expected;
        }

        struct InboundChannel
        {
            std::uint64_t source{ 0 };
            DataType type{ DataType::kAppData };
            std::string bytes;
            int opens{ 0 };
        };

        struct ChannelClose
        {
            std::uint64_t node_id{ 0 };
            bool reset{ false };
        };

        /// Retries while no route to the node is known yet.
        NodeChannelResult OpenChannel(std::uint64_t node_id,
                                      DataType type,
                                      uint32_t ttl_ms,
                                      std::chrono::milliseconds timeout)
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            NodeChannelResult result;
            do {
                result = node_->CreateNodeChannel(node_id, type, 5, ttl_ms);
                if (result.status != NodeChannelStatus::kErrorNoRoute) {
                    return result;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            } while (std::chrono::steady_clock::now() < deadline);
            return result;
        }

        NodeChannelStatus SendChannel(std::uint64_t channel_id, std::string_view text)
        {
            return node_->SendToNodeChannel(channel_id, std::make_shared<const std::vector<uint8_t>>(Bytes(text)));
        }

        /// Id of the inbound channel whose bytes so far equal `text`.
        std::optional<std::uint64_t> WaitChannelText(std::string_view text, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            std::optional<std::uint64_t> found;
            app_.cv.wait_for(lock, timeout, [&] {
                for (const auto& [id, channel] : app_.channels) {
                    if (channel.bytes == text) {
                        found = id;
                        return true;
                    }
                }
                return false;
            });
            return found;
        }

        InboundChannel Inbound(std::uint64_t channel_id)
        {
            std::lock_guard lock(app_.mu);
            return app_.channels.at(channel_id);
        }

        std::size_t InboundChannelCount()
        {
            std::lock_guard lock(app_.mu);
            return app_.channels.size();
        }

        /// Runs inside OnPeerChannelData with the bytes received so far. Set it before the peers connect.
        void OnChannelData(std::function<void(std::uint64_t source, const std::string& bytes)> hook)
        {
            app_.on_channel_data = std::move(hook);
        }

        /// Runs inside the first OnPeerChannelData of each inbound channel. Set it before the peers connect.
        void OnChannelOpen(std::function<void(std::uint64_t channel_id)> hook)
        {
            app_.on_channel_open = std::move(hook);
        }

        std::optional<ChannelClose> WaitChannelClosed(std::uint64_t channel_id, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return app_.channel_closes.contains(channel_id); })) {
                return std::nullopt;
            }
            return app_.channel_closes.at(channel_id);
        }

        std::string Debug()
        {
            std::lock_guard lock(app_.mu);
            std::ostringstream out;
            out << "peers_up=" << app_.peers_up << " tracks=" << app_.tracks.size()
                << " subscribes=" << app_.subscribes.size() << " payloads=" << app_.received.size();
            return out.str();
        }

      private:
        class App : public Delegate
        {
          public:
            PeerManager* peers{ nullptr };
            std::mutex mu;
            std::condition_variable cv;
            int peers_up{ 0 };
            int peers_down{ 0 };
            int peers_down_without_id{ 0 };
            std::set<std::uint64_t> sessions_up;
            std::function<void(bool)> on_subscribe_change;
            std::map<TrackId, std::vector<uint8_t>> published;
            std::map<TrackId, std::vector<uint8_t>> received;
            std::map<TrackId, std::vector<std::vector<uint8_t>>> history;
            std::vector<TrackName> tracks;
            std::vector<TrackName> namespaces;
            std::map<TrackId, int> subscribes;
            std::function<void(std::uint64_t)> on_data;
            std::atomic<bool> subscribe_on_track{ false };
            std::atomic<bool> snapshot_on_up{ false };
            int callback_snapshots{ 0 };
            int stream_closed_snapshots{ 0 };
            std::function<PeerAdminResult(PeerManager&)> admin_on_up;
            std::optional<PeerAdminResult> admin_on_up_result;
            std::map<std::uint64_t, InboundChannel> channels;
            std::map<std::uint64_t, ChannelClose> channel_closes;
            std::function<void(std::uint64_t, const std::string&)> on_channel_data;
            std::function<void(std::uint64_t)> on_channel_open;

            void OnPeerChannelData(std::uint64_t source_node_id,
                                   std::uint64_t channel_id,
                                   DataType type,
                                   bool is_new_channel,
                                   std::shared_ptr<const std::vector<uint8_t>> data) override
            {
                std::string bytes;
                {
                    std::lock_guard lock(mu);
                    auto& channel = channels[channel_id];
                    channel.source = source_node_id;
                    channel.type = type;
                    if (is_new_channel) {
                        ++channel.opens;
                    }
                    if (data) {
                        channel.bytes.append(data->begin(), data->end());
                    }
                    bytes = channel.bytes;
                }
                cv.notify_all();
                if (is_new_channel && on_channel_open) {
                    on_channel_open(channel_id);
                }
                if (on_channel_data) {
                    on_channel_data(source_node_id, bytes);
                }
            }

            void OnPeerChannelClosed(std::uint64_t node_id, std::uint64_t channel_id, bool reset) override
            {
                {
                    std::lock_guard lock(mu);
                    channel_closes[channel_id] = ChannelClose{ node_id, reset };
                }
                cv.notify_all();
            }

            bool HasTrack(const TrackName& name) const
            {
                for (const auto& track : tracks) {
                    if (SameTrack(track, name)) {
                        return true;
                    }
                }
                return false;
            }

            bool HasNamespace(const TrackName& name) const
            {
                for (const auto& name_space : namespaces) {
                    if (SameTrack(name_space, name)) {
                        return true;
                    }
                }
                return false;
            }

            void OnPeerUp(std::uint64_t session_id) override
            {
                {
                    std::lock_guard lock(mu);
                    sessions_up.insert(session_id);
                }
                std::function<PeerAdminResult(PeerManager&)> admin;
                {
                    std::lock_guard lock(mu);
                    admin.swap(admin_on_up);
                }
                if (admin && peers != nullptr) {
                    auto result = admin(*peers);
                    std::lock_guard lock(mu);
                    admin_on_up_result = std::move(result);
                }
                if (snapshot_on_up && peers != nullptr) {
                    const auto snapshot = peers->Peers();
                    std::lock_guard lock(mu);
                    if (!snapshot.empty()) {
                        ++callback_snapshots;
                    }
                }
                {
                    std::lock_guard lock(mu);
                    ++peers_up;
                }
                cv.notify_all();
            }

            void OnPeerStreamClosed(ScopeId, std::uint64_t, std::uint64_t, bool) override
            {
                if (snapshot_on_up && peers != nullptr) {
                    const auto snapshot = peers->Peers();
                    std::lock_guard lock(mu);
                    if (!snapshot.empty()) {
                        ++stream_closed_snapshots;
                    }
                }
                cv.notify_all();
            }

            void OnPeerDown(std::uint64_t session_id) override
            {
                {
                    std::lock_guard lock(mu);
                    ++peers_down;
                    if (session_id == 0) {
                        ++peers_down_without_id;
                    }
                    sessions_up.erase(session_id);
                }
                cv.notify_all();
            }

            void OnPeerUnsubscribe(ScopeId, std::uint64_t, bool) override
            {
                if (on_subscribe_change) {
                    on_subscribe_change(false);
                }
            }

            void OnPeerSubscribe(const TrackName& name, std::uint64_t track_hash, const SubscribeParams&) override
            {
                if (on_subscribe_change) {
                    on_subscribe_change(true);
                }
                const TrackId track{ name.scope_id, track_hash };
                std::vector<uint8_t> payload;
                bool send = false;
                {
                    std::lock_guard lock(mu);
                    ++subscribes[track];
                    if (const auto it = published.find(track); it != published.end()) {
                        payload = it->second;
                        send = true;
                    }
                }

                if (send && peers != nullptr) {
                    auto bytes = std::make_shared<std::vector<uint8_t>>(std::move(payload));
                    peers->SendData(track.scope, track.hash, 10, 1000, DataType::kDatagram, 1, 0, std::move(bytes));
                }
                cv.notify_all();
            }

            void OnPeerTrack(const TrackName& name, Encoding, bool withdrawn) override
            {
                {
                    std::lock_guard lock(mu);
                    if (withdrawn) {
                        std::erase_if(tracks, [&](const TrackName& track) { return SameTrack(track, name); });
                    } else if (!HasTrack(name)) {
                        tracks.push_back(name);
                    }
                }
                if (subscribe_on_track && !withdrawn && peers != nullptr) {
                    SubscribeParams params;
                    params.priority = 10;
                    params.delivery_timeout_ms = 1000;
                    params.forward = 1;
                    peers->Subscribe(name, params);
                }
                cv.notify_all();
            }

            void OnPeerNamespace(ScopeId scope_id,
                                 const std::vector<std::vector<uint8_t>>& name_space,
                                 Encoding,
                                 bool withdrawn) override
            {
                const TrackName name{ name_space, {}, scope_id };
                {
                    std::lock_guard lock(mu);
                    if (withdrawn) {
                        std::erase_if(namespaces, [&](const TrackName& entry) { return SameTrack(entry, name); });
                    } else if (!HasNamespace(name)) {
                        namespaces.push_back(name);
                    }
                }
                cv.notify_all();
            }

            void OnPeerData(ScopeId scope_id,
                            std::uint64_t track_hash,
                            bool,
                            std::optional<std::uint64_t>,
                            std::shared_ptr<const std::vector<uint8_t>> data) override
            {
                if (!data) {
                    return;
                }
                std::function<void(std::uint64_t)> hook;
                {
                    std::lock_guard lock(mu);
                    const TrackId track{ scope_id, track_hash };
                    received[track] = *data;
                    history[track].push_back(*data);
                    hook = on_data;
                }
                cv.notify_all();
                if (hook) {
                    hook(track_hash);
                }
            }
        };

        uint16_t port_;
        App app_;
        std::unique_ptr<PeerManager> node_;
        std::shared_ptr<spdlog::logger> logger_;
    };

    void Exchange(Relay& left,
                  const TrackName& left_track,
                  const std::vector<uint8_t>& left_payload,
                  Relay& right,
                  const TrackName& right_track,
                  const std::vector<uint8_t>& right_payload)
    {
        const auto left_hash = PeerManager::HashTrack(left_track);
        const auto right_hash = PeerManager::HashTrack(right_track);

        left.Publish(left_track, left_payload);
        right.Publish(right_track, right_payload);

        INFO("left " << left.Debug());
        INFO("right " << right.Debug());
        REQUIRE_MESSAGE(left.WaitTrack(right_track, kWait), "timed out waiting for the right-hand track announcement");
        REQUIRE_MESSAGE(right.WaitTrack(left_track, kWait), "timed out waiting for the left-hand track announcement");

        left.Subscribe(right_track);
        right.Subscribe(left_track);

        // The publisher sends one datagram from OnPeerSubscribe. A relay drops it when it arrives
        // before the SNS that tells the relay where to send it, so send it again until it arrives.
        const auto deliver =
          [](Relay& sender, Relay& receiver, const TrackName& track, const std::vector<uint8_t>& payload) {
              const auto id = IdOf(track);
              const auto deadline = std::chrono::steady_clock::now() + kWait;
              for (std::uint64_t group = 2; !receiver.WaitPayload(id, std::chrono::milliseconds(500)); ++group) {
                  if (std::chrono::steady_clock::now() >= deadline) {
                      return false;
                  }
                  sender.Send(id, DataType::kDatagram, group, payload);
              }
              return true;
          };
        REQUIRE_MESSAGE(deliver(right, left, right_track, right_payload),
                        "timed out waiting for the right-hand object");
        REQUIRE_MESSAGE(deliver(left, right, left_track, left_payload), "timed out waiting for the left-hand object");

        CHECK(BytesAsText(left.Payload(right_hash)) == BytesAsText(right_payload));
        CHECK(BytesAsText(right.Payload(left_hash)) == BytesAsText(left_payload));
        CHECK(left.SawSubscribe(left_hash));
        CHECK(right.SawSubscribe(right_hash));
    }

    NodeInfo RawNodeInfo(const std::string& contact)
    {
        NodeInfo info;
        info.id = std::hash<std::string>{}(contact);
        info.contact = contact;
        return info;
    }

    std::vector<uint8_t> ConnectBytes(const std::string& contact)
    {
        Connect connect;
        connect.mode = PeerMode::kBoth;
        connect.node_info = RawNodeInfo(contact);
        return connect.Serialize();
    }

    std::vector<uint8_t> ConnectOkBytes(const std::string& contact)
    {
        ConnectResponse response;
        response.error = ProtocolError::kNoError;
        response.node_info = RawNodeInfo(contact);
        return response.Serialize();
    }

    std::vector<uint8_t> ConnectErrorBytes()
    {
        ConnectResponse response;
        response.error = ProtocolError::kConnectError;
        return response.Serialize();
    }

    // Records what a raw QUIC peer receives and when its connection closes.
    class RawControl
    {
      public:
        QuicConnection::Handlers Handlers(std::function<void(std::uint64_t stream_id)> on_first_message)
        {
            QuicConnection::Handlers handlers;
            handlers.on_stream = [this, on_first_message](uint64_t stream_id, bool, std::vector<uint8_t> data, bool) {
                bool first = false;
                {
                    std::lock_guard lock(mu_);
                    received_.insert(received_.end(), data.begin(), data.end());
                    if (!answered_ && received_.size() >= kCommonHeadersSize) {
                        const auto length = ValueOf<uint32_t>({ received_.begin() + 3, received_.begin() + 7 });
                        first = answered_ = received_.size() >= kCommonHeadersSize + length;
                    }
                }
                if (first && on_first_message) {
                    on_first_message(stream_id);
                }
                cv_.notify_all();
            };
            handlers.on_closed = [this](uint64_t peer_error) {
                {
                    std::lock_guard lock(mu_);
                    closed_ = true;
                    peer_error_ = peer_error;
                }
                cv_.notify_all();
            };
            return handlers;
        }

        bool WaitAnswered(std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(mu_);
            return cv_.wait_for(lock, timeout, [&] { return answered_; });
        }

        bool WaitClosed(std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(mu_);
            return cv_.wait_for(lock, timeout, [&] { return closed_; });
        }

        uint64_t PeerError()
        {
            std::lock_guard lock(mu_);
            return peer_error_;
        }

      private:
        std::mutex mu_;
        std::condition_variable cv_;
        std::vector<uint8_t> received_;
        bool answered_{ false };
        bool closed_{ false };
        uint64_t peer_error_{ 0 };
    };

    class RawDialer
    {
      public:
        RawDialer(const TestIdentity& identity, uint16_t port, std::vector<uint8_t> connect, const std::string& alpn)
        {
            auto handlers = control.Handlers({});
            handlers.on_ready = [this, connect = std::move(connect)] {
                const auto stream = connection_->OpenBidirectional(0);
                control_stream_.store(stream->id);
                connection_->Send(stream->id, connect, false);
            };
            connection_ =
              QuicEndpoint::Dial(identity.cert(), identity.key(), "127.0.0.1", port, std::move(handlers), alpn);
            connection_->Start();
        }

        ~RawDialer()
        {
            connection_->SetHandlers({});
            connection_->Close();
            connection_->StopEndpoint();
        }

        /// Valid once the relay has identified this dialer.
        void SendControl(std::span<const uint8_t> bytes) { connection_->Send(control_stream_.load(), bytes, false); }

        void SendDatagram(std::span<const uint8_t> bytes) { connection_->SendDatagram(bytes); }

        /// Opens a unidirectional stream and sends `bytes` on it.
        void SendStream(std::span<const uint8_t> bytes)
        {
            const auto stream = connection_->OpenUnidirectional(0);
            REQUIRE(stream != nullptr);
            connection_->Send(stream->id, bytes, false);
        }

        RawControl control;

      private:
        std::shared_ptr<QuicConnection> connection_;
        std::atomic<uint64_t> control_stream_{ 0 };
    };

    class RawListener
    {
      public:
        RawListener(const TestIdentity& identity, std::vector<uint8_t> response)
          : port_(EphemeralPort())
        {
            endpoint_ = QuicEndpoint::Listen(
              identity.cert(), identity.key(), port_, [this, response](const std::shared_ptr<QuicConnection>& conn) {
                  {
                      std::lock_guard lock(mu_);
                      connections_.push_back(conn);
                  }
                  std::weak_ptr<QuicConnection> weak = conn;
                  conn->SetHandlers(control.Handlers([weak, response](std::uint64_t stream_id) {
                      if (const auto locked = weak.lock()) {
                          locked->Send(stream_id, response, false);
                      }
                  }));
              });
        }

        ~RawListener()
        {
            {
                std::lock_guard lock(mu_);
                for (const auto& conn : connections_) {
                    conn->SetHandlers({});
                }
            }
            endpoint_->Shutdown();
        }

        uint16_t port() const { return port_; }

        RawControl control;

      private:
        uint16_t port_;
        std::mutex mu_;
        std::vector<std::shared_ptr<QuicConnection>> connections_;
        std::shared_ptr<QuicEndpoint> endpoint_;
    };

    /// Returns once `to` has handled everything `from` sent before on their control stream.
    void SyncControl(Relay& from, Relay& to, std::string_view marker)
    {
        const auto track = MakeTrack("sync", marker);
        from.Publish(track, Bytes(marker));
        REQUIRE(to.WaitTrack(track, kWait));
    }

} // namespace

TEST_CASE("Two relays exchange publish, subscribe, and data")
{
    // listener (edge) <--dial-- dialer (edge)
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);

    const auto left_track = MakeTrack("edge-a", "object");
    const auto right_track = MakeTrack("edge-b", "object");
    Exchange(listener, left_track, Bytes("from-a"), dialer, right_track, Bytes("from-b"));
}

TEST_CASE("Three relays in a chain forward through a via")
{
    // left (edge) <--dial-- via (kVia) <--dial-- right (edge)
    // The via does not publish. It forwards announces, subscribes, and datagrams both ways.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto left_track = MakeTrack("edge-left", "object");
    const auto right_track = MakeTrack("edge-right", "object");
    Exchange(left, left_track, Bytes("from-left"), right, right_track, Bytes("from-right"));

    const auto left_hash = PeerManager::HashTrack(left_track);
    const auto right_hash = PeerManager::HashTrack(right_track);
    REQUIRE_MESSAGE(via.WaitTrack(left_track, kWait), "via did not observe the left announcement");
    REQUIRE_MESSAGE(via.WaitTrack(right_track, kWait), "via did not observe the right announcement");
    CHECK(via.SawSubscribe(left_hash));
    CHECK(via.SawSubscribe(right_hash));
    CHECK(via.PayloadCount() == 0);
}

TEST_CASE("Dropping the via relay does not crash the edges")
{
    // left <--dial-- via <--dial-- right, then the via goes away.
    // Each edge still holds the other edge's subscribe, learned through the via. Tearing that
    // session down must withdraw those subscribes without throwing.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    auto via = std::make_unique<Relay>(
      "via-mid",
      NodeType::kVia,
      std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } },
      identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via->port() } }, identity);

    const auto left_track = MakeTrack("edge-left", "object");
    const auto right_track = MakeTrack("edge-right", "object");
    Exchange(left, left_track, Bytes("from-left"), right, right_track, Bytes("from-right"));

    const int left_down = left.PeersDown();
    const int right_down = right.PeersDown();
    via.reset();

    REQUIRE_MESSAGE(left.WaitPeersDown(left_down + 1, kWait), "left did not observe the via disconnect");
    REQUIRE_MESSAGE(right.WaitPeersDown(right_down + 1, kWait), "right did not observe the via disconnect");
}

TEST_CASE("Another thread can call the peer manager during a subscribe callback")
{
    // An application often takes one lock in its callbacks and around its calls to the peer manager.
    // Such a call must return while a callback runs, or the two threads wait for each other.
    const TestIdentity identity;

    const auto track = MakeTrack("edge-pub", "live");
    const auto hash = PeerManager::HashTrack(track);
    std::promise<bool> subscribed;
    std::promise<bool> unsubscribed;
    std::vector<std::future<bool>> calls;
    std::atomic<int> step{ 0 };

    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    publisher.OnSubscribeChange([&](bool subscribe) {
        if (step != (subscribe ? 0 : 1)) {
            return;
        }
        ++step;
        calls.push_back(std::async(std::launch::async, [&] { return publisher.HasSubscribers(hash); }));
        const bool returned = calls.back().wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        (subscribe ? subscribed : unsubscribed).set_value(returned);
    });

    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);
    publisher.Publish(track, Bytes("start"));
    REQUIRE(subscriber.WaitTrack(track, kWait));

    auto during_subscribe = subscribed.get_future();
    subscriber.Subscribe(track);
    REQUIRE(during_subscribe.wait_for(kWait) == std::future_status::ready);
    CHECK_MESSAGE(during_subscribe.get(), "the call waited for OnPeerSubscribe to return");

    auto during_unsubscribe = unsubscribed.get_future();
    subscriber.Unsubscribe(hash);
    REQUIRE(during_unsubscribe.wait_for(kWait) == std::future_status::ready);
    CHECK_MESSAGE(during_unsubscribe.get(), "the call waited for OnPeerUnsubscribe to return");
}

TEST_CASE("Subscribe callbacks keep the order of the changes")
{
    // The publisher has accepted one subscriber and dialed the other, so two threads report to it.
    const TestIdentity identity;

    const auto track = MakeTrack("edge-pub", "live");
    const auto hash = PeerManager::HashTrack(track);
    std::mutex mutex;
    std::string order;
    std::promise<void> held;
    std::promise<void> release;
    const auto released = release.get_future().share();

    Relay dialed("edge-dialed", NodeType::kEdge, {}, identity);
    Relay publisher("edge-pub", NodeType::kEdge, { { "127.0.0.1", dialed.port() } }, identity);
    publisher.OnSubscribeChange([&](bool subscribe) {
        std::unique_lock lock(mutex);
        order += subscribe ? "+" : "-";
        if (order.size() == 1) {
            lock.unlock();
            held.set_value();
            released.wait_for(kWait);
            lock.lock();
            order += "|";
        }
    });
    Relay accepted("edge-accepted", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);
    publisher.Publish(track, Bytes("start"));
    REQUIRE(dialed.WaitTrack(track, kWait));
    REQUIRE(accepted.WaitTrack(track, kWait));

    const auto wait = [](const std::function<bool()>& ready) {
        const auto deadline = std::chrono::steady_clock::now() + kWait;
        while (!ready() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return ready();
    };

    // The publisher answers each change with an SNS, so the dialed relay shows when it has handled it.
    accepted.Subscribe(track);
    REQUIRE(held.get_future().wait_for(kWait) == std::future_status::ready);
    dialed.Subscribe(track);
    CHECK(wait([&] { return dialed.Publishes("edge-pub") == 1; }));
    dialed.Unsubscribe(hash);
    CHECK(wait([&] { return dialed.Publishes("edge-pub") == 0; }));
    release.set_value();

    CHECK(wait([&] {
        std::lock_guard lock(mutex);
        return order == "+|+-";
    }));
}

TEST_CASE("Another thread can call the peer manager during a subscribe callback from a local announce")
{
    // The subscribe arrives first, so the publisher's own announce reports it. That runs on the
    // announcing thread, or on the network thread when it is still reporting the first subscribe.
    const TestIdentity identity;

    const auto track = MakeTrack("edge-pub", "live");
    const auto id = IdOf(track);
    std::atomic<bool> armed{ false };
    std::promise<bool> reported;
    std::future<bool> call;

    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    publisher.OnSubscribeChange([&](bool subscribe) {
        if (!subscribe || !armed.exchange(false)) {
            return;
        }
        call = std::async(std::launch::async, [&] { return publisher.HasSubscribers(id); });
        reported.set_value(call.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    });
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);
    subscriber.Subscribe(track);
    REQUIRE(publisher.WaitSubscribeCount(id, 1, kWait));

    armed = true;
    auto during_announce = reported.get_future();
    publisher.Publish(track, Bytes("start"));
    REQUIRE(during_announce.wait_for(kWait) == std::future_status::ready);
    CHECK_MESSAGE(during_announce.get(), "the call waited for the announce's OnPeerSubscribe to return");
}

TEST_CASE("Three relays with a stub exchange publish, subscribe, and data")
{
    // stub (kStub) --dial--> parent (edge) <--dial-- far (edge)
    // Nothing dials the stub. The parent forwards between the stub and the far edge.
    const TestIdentity identity;

    Relay parent("edge-parent", NodeType::kEdge, {}, identity);
    // `far` is an empty macro in the Windows headers pulled in by winsock.
    Relay far_edge("edge-far", NodeType::kEdge, { { "127.0.0.1", parent.port() } }, identity);
    Relay stub("stub", NodeType::kStub, { { "127.0.0.1", parent.port() } }, identity);

    const auto stub_track = MakeTrack("stub", "object");
    const auto far_track = MakeTrack("edge-far", "object");
    Exchange(stub, stub_track, Bytes("from-stub"), far_edge, far_track, Bytes("from-far"));

    const auto stub_hash = PeerManager::HashTrack(stub_track);
    const auto far_hash = PeerManager::HashTrack(far_track);
    REQUIRE_MESSAGE(parent.WaitTrack(stub_track, kWait), "parent did not observe the stub announcement");
    REQUIRE_MESSAGE(parent.WaitTrack(far_track, kWait), "parent did not observe the far announcement");
    CHECK(parent.SawSubscribe(stub_hash));
    CHECK(parent.SawSubscribe(far_hash));
    CHECK(parent.PayloadCount() == 0);
}

TEST_CASE("Direct peer takes new streams and leaves the open stream on the chain")
{
    // left (publisher) <-- via <-- right (subscriber), then right dials left directly.
    // The subgroup already open stays on the via. The next subgroup uses the direct peer.
    // After that subgroup ends, dropping the via leaves the direct subgroup running.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    auto via = std::make_unique<Relay>(
      "via-mid", NodeType::kVia, std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via->port() } }, identity);

    const auto track = MakeTrack("edge-left", "live");
    const auto hash = PeerManager::HashTrack(track);
    Exchange(left, track, Bytes("from-left"), right, MakeTrack("edge-right", "live"), Bytes("from-right"));

    left.Send(hash, DataType::kNewStream, 1, Bytes("g1-a"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g1-a", kWait), "first subgroup did not arrive through the via");
    left.Send(hash, DataType::kExistingStream, 1, Bytes("g1-b"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g1-b", kWait), "continuation of the first subgroup did not arrive");

    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    INFO("via tracks " << left.SubscribeTracks("via-mid") << " direct " << left.SubscribeTracks("edge-right"));
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("edge-right", 1, kWait), "direct peer did not take the new-stream path");
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("via-mid", 1, kWait), "open subgroup was dropped from the via");

    left.Send(hash, DataType::kExistingStream, 1, Bytes("g1-c"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g1-c", kWait), "open subgroup stopped when the direct peer came up");

    left.Send(hash, DataType::kNewStream, 2, Bytes("g2-a"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g2-a", kWait), "new subgroup did not start on the direct peer");

    left.EndGroup(hash, 1);
    INFO("after end via " << left.SubscribeTracks("via-mid") << " direct " << left.SubscribeTracks("edge-right"));
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("via-mid", 0, kWait), "via kept the track after its subgroup ended");
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("edge-right", 1, kWait), "direct peer lost the track still in progress");

    via.reset();

    left.Send(hash, DataType::kExistingStream, 2, Bytes("g2-b"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g2-b", kWait), "direct subgroup did not survive losing the via");
    left.Send(hash, DataType::kNewStream, 3, Bytes("g3-a"));
    REQUIRE_MESSAGE(right.WaitBytes(hash, "g3-a", kWait), "subgroup started after the via was gone did not arrive");
}

TEST_CASE("Removing the direct peer sends the next subgroup both ways through the via")
{
    // left <-- via <-- right, then right dials left. After the direct path is the only one
    // carrying each track, removing it must send the next subgroup both ways through the via.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via(
      "via-mid", NodeType::kVia, std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    // Known to right only through left once the direct session exists, so that session is the
    // best next hop for two nodes. Removing it must still move the live tracks.
    Relay leaf("edge-leaf", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);
    const auto leaf_track = MakeTrack("edge-leaf", "live");
    leaf.Publish(leaf_track, Bytes("from-leaf"));

    const auto left_track = MakeTrack("edge-left", "live");
    const auto right_track = MakeTrack("edge-right", "live");
    const auto left_hash = PeerManager::HashTrack(left_track);
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(left, left_track, Bytes("from-left"), right, right_track, Bytes("from-right"));

    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(left.WaitSubscribeTracksAtLeast("edge-right", 1, kWait),
                    "left did not move its track onto the direct peer");
    REQUIRE_MESSAGE(right.WaitSubscribeTracksAtLeast("edge-left", 1, kWait),
                    "right did not move its track onto the direct peer");

    left.Send(left_hash, DataType::kNewStream, 1, Bytes("left-direct"));
    right.Send(right_hash, DataType::kNewStream, 1, Bytes("right-direct"));
    REQUIRE_MESSAGE(right.WaitBytes(left_hash, "left-direct", kWait), "left subgroup did not arrive on the direct peer");
    REQUIRE_MESSAGE(left.WaitBytes(right_hash, "right-direct", kWait), "right subgroup did not arrive on the direct peer");
    REQUIRE_MESSAGE(right.WaitTrack(leaf_track, kWait), "right did not learn the leaf through the direct peer");

    const int left_down = left.PeersDown();
    const auto removed = right.Remove("127.0.0.1", left.port());
    REQUIRE_MESSAGE(removed.ok, removed.message);
    REQUIRE_MESSAGE(left.WaitPeersDown(left_down + 1, kWait), "left did not observe the direct peer close");

    REQUIRE_MESSAGE(left.WaitSubscribeTracksAtLeast("via-mid", 1, kWait), "left did not move the next subgroup onto the via");
    REQUIRE_MESSAGE(right.WaitSubscribeTracksAtLeast("via-mid", 1, kWait), "right did not move the next subgroup onto the via");
    REQUIRE_MESSAGE(via.WaitBothWays("edge-left", kWait), "via is not forwarding both ways with left");
    REQUIRE_MESSAGE(via.WaitBothWays("edge-right", kWait), "via is not forwarding both ways with right");

    left.Send(left_hash, DataType::kNewStream, 2, Bytes("left-via"));
    right.Send(right_hash, DataType::kNewStream, 2, Bytes("right-via"));
    REQUIRE_MESSAGE(right.WaitBytes(left_hash, "left-via", kWait), "left subgroup did not fall back through the via");
    REQUIRE_MESSAGE(left.WaitBytes(right_hash, "right-via", kWait), "right subgroup did not fall back through the via");
}

TEST_CASE("An SNS withdrawal that passes the last object does not lose it")
{
    // left (publisher) <-- via <-- right (subscriber), then right dials left directly.
    // The open group stays on the via. Its last object takes many packets, and left withdraws the
    // SNS right behind it, on the control stream.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto track = MakeTrack("edge-left", "live");
    const auto hash = PeerManager::HashTrack(track);
    Exchange(left, track, Bytes("from-left"), right, MakeTrack("edge-right", "live"), Bytes("from-right"));
    const auto right_publishes = right.Publishes("via-mid");

    left.Send(hash, DataType::kNewStream, 1, Bytes("g1-a"));
    REQUIRE(right.WaitBytes(hash, "g1-a", kWait));
    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("edge-right", 1, kWait), "left did not move right onto the direct peer");

    const auto sent = Bytes("from-left").size() + Bytes("g1-a").size();
    const std::vector<uint8_t> last(256 * 1024, 'x');
    left.Send(hash, DataType::kExistingStream, 1, last);
    left.EndGroup(hash, 1);
    CHECK_MESSAGE(right.WaitByteCount(hash, sent + last.size(), kWait), "the last object did not arrive in full");
    CHECK_MESSAGE(right.WaitPublishes("via-mid", right_publishes - 1, kWait), "right kept the withdrawn SNS");
}

TEST_CASE("A path change while the via opens a stream keeps the group")
{
    // left (publisher) <-- via (subscriber) <-- right (subscriber), then right dials left directly.
    // The via has the first object of a group, and its stream to right is not open yet, when left
    // takes right out of the SNS. The group must still reach right through the via, and the via must
    // drop that path when the group ends.
    const TestIdentity identity;

    bool ends_unopened = false;
    SUBCASE("the group goes on after the stream is open") {}
    SUBCASE("the group ends before the stream is open")
    {
        ends_unopened = true;
    }

    const auto track = MakeTrack("edge-left", "live");
    const auto gate_track = MakeTrack("edge-right", "gate");
    const auto hash = PeerManager::HashTrack(track);
    const auto gate_hash = PeerManager::HashTrack(gate_track);
    std::promise<void> held;
    std::promise<void> release;
    std::atomic<bool> once{ false };

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    Exchange(left, track, Bytes("from-left"), right, gate_track, Bytes("from-right"));
    via.Subscribe(gate_track);
    via.Subscribe(track);
    REQUIRE(right.WaitSubscribeCount(gate_hash, 2, kWait));
    REQUIRE(left.WaitSubscribeCount(hash, 2, kWait));
    SyncControl(right, via, "gate");
    SyncControl(left, via, "subscribed");
    const auto via_tracks = via.SubscribeTracks("edge-right");

    // The via opens streams to right on the thread that delivers right's objects. Hold that thread.
    via.OnData([&, released = release.get_future().share()](std::uint64_t track_hash) {
        if (track_hash == gate_hash && !once.exchange(true)) {
            held.set_value();
            released.wait_for(kWait);
        }
    });
    right.Send(gate_hash, DataType::kDatagram, 2, Bytes("hold"));
    REQUIRE(held.get_future().wait_for(kWait) == std::future_status::ready);

    left.Send(hash, DataType::kNewStream, 2, Bytes("g2-a"));
    REQUIRE(via.WaitBytes(hash, "g2-a", kWait));
    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("edge-right", 1, kWait), "left did not move right onto the direct peer");
    if (ends_unopened) {
        left.EndGroup(hash, 2);
    }
    SyncControl(left, via, "moved");
    release.set_value();

    if (!ends_unopened) {
        REQUIRE_MESSAGE(right.WaitBytes(hash, "g2-a", kWait), "the group was lost on the via");
        left.Send(hash, DataType::kExistingStream, 2, Bytes("g2-b"));
        REQUIRE_MESSAGE(right.WaitBytes(hash, "g2-b", kWait), "the rest of the group was lost on the via");
        left.EndGroup(hash, 2);
    }
    CHECK_MESSAGE(via.WaitSubscribeTracks("edge-right", via_tracks - 1, kWait),
                  "the via kept the old path after the group ended");
}

TEST_CASE("Raising a direct session metric moves the next subgroup onto the via")
{
    // left <-- via <-- right, then right dials left. Raising the metric right advertises on the
    // direct session makes that path cost more than the via. Left, which receives the advertisement,
    // sends the next subgroup to right through the via.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via(
      "via-mid", NodeType::kVia, std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto left_track = MakeTrack("edge-left", "live");
    const auto right_track = MakeTrack("edge-right", "live");
    const auto left_hash = PeerManager::HashTrack(left_track);
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(left, left_track, Bytes("from-left"), right, right_track, Bytes("from-right"));

    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(left.WaitSubscribeTracksAtLeast("edge-right", 1, kWait),
                    "left did not move its track onto the direct peer");
    REQUIRE_MESSAGE(right.WaitSubscribeTracksAtLeast("edge-left", 1, kWait),
                    "right did not move its track onto the direct peer");

    // Direct sum is the raised metric. The via sum is right's node metric plus via's hop, 200.
    // Right also treats that session metric as a cost of using the direct next hop.
    const auto raised = right.SetMetric("127.0.0.1", left.port(), 1000);
    REQUIRE_MESSAGE(raised.ok, raised.message);

    REQUIRE_MESSAGE(left.WaitSubscribeTracksAtLeast("via-mid", 1, kWait),
                    "left did not move the next subgroup onto the via after the metric change");
    REQUIRE_MESSAGE(left.WaitSubscribeTracks("edge-right", 0, kWait),
                    "left kept the direct peer after it became the more expensive path");
    REQUIRE_MESSAGE(right.WaitSubscribeTracksAtLeast("via-mid", 1, kWait),
                    "right did not move the next subgroup onto the via after raising its session metric");
    REQUIRE_MESSAGE(right.WaitSubscribeTracks("edge-left", 0, kWait),
                    "right kept the direct peer after raising its session metric");
    REQUIRE_MESSAGE(via.WaitBothWays("edge-left", kWait), "via is not forwarding both ways with left");
    REQUIRE_MESSAGE(via.WaitBothWays("edge-right", kWait), "via is not forwarding both ways with right");

    left.Send(left_hash, DataType::kNewStream, 1, Bytes("left-via"));
    right.Send(right_hash, DataType::kNewStream, 1, Bytes("right-via"));
    REQUIRE_MESSAGE(right.WaitBytes(left_hash, "left-via", kWait),
                    "left subgroup did not arrive through the via after the metric change");
    REQUIRE_MESSAGE(left.WaitBytes(right_hash, "right-via", kWait),
                    "right subgroup did not arrive through the via after the metric change");
}

TEST_CASE("Restarting the edge peer resumes both publishes")
{
    // left <-- via <-- right. Both edges publish and subscribe. Restarting right's session
    // has to advertise the tracks again and deliver the next subgroup both ways.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via(
      "via-mid", NodeType::kVia, std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto left_track = MakeTrack("edge-left", "live");
    const auto right_track = MakeTrack("edge-right", "live");
    const auto left_hash = PeerManager::HashTrack(left_track);
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(left, left_track, Bytes("from-left"), right, right_track, Bytes("from-right"));

    const auto restarted = right.Restart("127.0.0.1", via.port());
    REQUIRE_MESSAGE(restarted.ok, restarted.message);

    REQUIRE_MESSAGE(left.WaitTrack(right_track, kWait), "left did not learn right's track after the peer restarted");
    REQUIRE_MESSAGE(right.WaitTrack(left_track, kWait), "right did not learn left's track after the peer restarted");
    REQUIRE_MESSAGE(left.WaitSubscribeCount(left_hash, 2, kWait),
                    "left was not asked to publish again after the peer restarted");
    REQUIRE_MESSAGE(right.WaitSubscribeCount(right_hash, 2, kWait),
                    "right was not asked to publish again after the peer restarted");

    left.Send(left_hash, DataType::kNewStream, 2, Bytes("left-restored"));
    right.Send(right_hash, DataType::kNewStream, 2, Bytes("right-restored"));
    REQUIRE_MESSAGE(right.WaitBytes(left_hash, "left-restored", kWait),
                    "left subgroup did not resume after the peer restarted");
    REQUIRE_MESSAGE(left.WaitBytes(right_hash, "right-restored", kWait),
                    "right subgroup did not resume after the peer restarted");
}

namespace {

    std::pair<std::uint16_t, std::uint16_t> TwoPorts()
    {
        const auto first = EphemeralPort();
        auto second = EphemeralPort();
        while (second == first) {
            second = EphemeralPort();
        }
        return { first, second };
    }

    /// Sends datagrams in new groups until one arrives. A datagram sent while forwarding is
    /// still being rebuilt is dropped, so a single send is not enough after churn.
    bool SendUntilReceived(Relay& sender,
                           Relay& receiver,
                           std::uint64_t track_hash,
                           std::uint64_t first_group,
                           std::string_view text)
    {
        const auto deadline = std::chrono::steady_clock::now() + kWait;
        for (auto group = first_group; std::chrono::steady_clock::now() < deadline; ++group) {
            sender.Send(track_hash, DataType::kDatagram, group, Bytes(text));
            if (receiver.WaitBytes(track_hash, text, std::chrono::milliseconds(200))) {
                return true;
            }
        }
        return false;
    }

    class CountingDelegate : public Delegate
    {
      public:
        void OnPeerData(ScopeId,
                        std::uint64_t,
                        bool,
                        std::optional<std::uint64_t>,
                        std::shared_ptr<const std::vector<uint8_t>>) override
        {
            ++data;
        }

        std::atomic<int> data{ 0 };
    };

    class Repeat
    {
      public:
        Repeat(std::function<void(int)> fn, std::chrono::milliseconds pause)
          : thread_([this, fn = std::move(fn), pause] {
              for (int i = 0; !stop_; ++i) {
                  fn(i);
                  std::this_thread::sleep_for(pause);
              }
          })
        {
        }

        ~Repeat()
        {
            stop_ = true;
            thread_.join();
        }

        Repeat(const Repeat&) = delete;
        Repeat& operator=(const Repeat&) = delete;

      private:
        std::atomic<bool> stop_{ false };
        std::thread thread_;
    };

} // namespace

TEST_CASE("Relays that dial each other both connect and exchange data")
{
    // a --dial--> b and b --dial--> a at the same time. a starts before b listens, so its
    // first attempt has to succeed once b comes up or on a later redial.
    const TestIdentity identity;
    const auto [port_a, port_b] = TwoPorts();

    Relay a("edge-a", NodeType::kEdge, { { "127.0.0.1", port_b } }, identity, port_a);
    Relay b("edge-b", NodeType::kEdge, { { "127.0.0.1", port_a } }, identity, port_b);

    REQUIRE_MESSAGE(a.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait), "a did not connect its dial to b");
    REQUIRE_MESSAGE(b.WaitConnectedTo("edge-a", PeerOrigin::kDialed, kWait), "b did not connect its dial to a");

    Exchange(a, MakeTrack("edge-a", "object"), Bytes("from-a"), b, MakeTrack("edge-b", "object"), Bytes("from-b"));
}

TEST_CASE("A relay that restarts on the same port is dialed again")
{
    const TestIdentity identity;

    auto left = std::make_unique<Relay>("edge-left", NodeType::kEdge, std::vector<std::pair<std::string, uint16_t>>{}, identity);
    const auto left_port = left->port();
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left_port } }, identity);

    Exchange(*left,
             MakeTrack("edge-left", "before"),
             Bytes("left-before"),
             right,
             MakeTrack("edge-right", "before"),
             Bytes("right-before"));

    const int right_down = right.PeersDown();
    left.reset();
    REQUIRE_MESSAGE(right.WaitPeersDown(right_down + 1, kWait), "right did not observe left going away");

    left = std::make_unique<Relay>(
      "edge-left", NodeType::kEdge, std::vector<std::pair<std::string, uint16_t>>{}, identity, left_port);
    REQUIRE_MESSAGE(right.WaitConnectedTo("edge-left", PeerOrigin::kDialed, kWait),
                    "right did not dial left again after it restarted");

    Exchange(*left,
             MakeTrack("edge-left", "after"),
             Bytes("left-after"),
             right,
             MakeTrack("edge-right", "after"),
             Bytes("right-after"));
}

TEST_CASE("An accepted peer added by address is dialed when its inbound session drops")
{
    const TestIdentity identity;

    Relay a("edge-a", NodeType::kEdge, {}, identity);
    Relay b("edge-b", NodeType::kEdge, { { "127.0.0.1", a.port() } }, identity);
    REQUIRE_MESSAGE(a.WaitConnectedTo("edge-b", PeerOrigin::kAccepted, kWait), "a did not accept b");

    const auto added = a.Add("127.0.0.1", b.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    CHECK(added.message.find("already accepted") != std::string::npos);

    const auto removed = b.Remove("127.0.0.1", a.port());
    REQUIRE_MESSAGE(removed.ok, removed.message);

    REQUIRE_MESSAGE(a.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait),
                    "a did not dial b after the inbound session closed");
    Exchange(a, MakeTrack("edge-a", "object"), Bytes("from-a"), b, MakeTrack("edge-b", "object"), Bytes("from-b"));
}

TEST_CASE("An admin call on one peer address leaves the other sessions from that host")
{
    // up <--dial-- hub <--dial-- down, all on 127.0.0.1. Hub's session from down is accepted, so its
    // port is down's source port. An admin call on up's listen port must not touch it, and an admin
    // call on down's source port must touch only that session.
    const TestIdentity identity;

    Relay up("edge-up", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, { { "127.0.0.1", up.port() } }, identity);
    Relay down("edge-down", NodeType::kEdge, { { "127.0.0.1", hub.port() } }, identity);
    REQUIRE(hub.WaitConnectedTo("edge-up", PeerOrigin::kDialed, kWait));
    REQUIRE(hub.WaitConnectedTo("edge-down", PeerOrigin::kAccepted, kWait));

    const auto snapshot_of = [&](const std::string& contact) {
        for (const auto& peer : hub.node().Peers()) {
            if (peer.identified && peer.contact == contact && peer.status == PeerLinkStatus::kConnected) {
                return peer;
            }
        }
        return PeerSnapshot{};
    };
    const auto up_before = snapshot_of("edge-up");
    const auto down_before = snapshot_of("edge-down");
    REQUIRE(up_before.session_id != 0);
    REQUIRE(down_before.session_id != 0);
    const int up_down = up.PeersDown();
    const int down_down = down.PeersDown();

    SUBCASE("restarting the dialed peer")
    {
        const auto restarted = hub.Restart("127.0.0.1", up.port());
        REQUIRE_MESSAGE(restarted.ok, restarted.message);
        CHECK(restarted.message == "Restarted peer 127.0.0.1:" + std::to_string(up.port()));
        REQUIRE(up.WaitPeersDown(up_down + 1, kWait));
        REQUIRE(hub.WaitConnectedTo("edge-up", PeerOrigin::kDialed, kWait));
    }
    SUBCASE("removing the dialed peer")
    {
        const auto removed = hub.Remove("127.0.0.1", up.port());
        REQUIRE_MESSAGE(removed.ok, removed.message);
        REQUIRE(up.WaitPeersDown(up_down + 1, kWait));
    }
    SUBCASE("setting the dialed peer metric")
    {
        const auto raised = hub.SetMetric("127.0.0.1", up.port(), 700);
        REQUIRE_MESSAGE(raised.ok, raised.message);
        REQUIRE(hub.WaitPeer([](const PeerSnapshot& peer) { return peer.contact == "edge-up" && peer.metric == 700; },
                             kWait));
        CHECK(snapshot_of("edge-down").metric == down_before.metric);
    }
    SUBCASE("restarting the accepted peer by the address Peers reports")
    {
        const auto restarted = hub.Restart(down_before.host, down_before.port);
        REQUIRE_MESSAGE(restarted.ok, restarted.message);
        CHECK(restarted.message.find("accepted as inbound") != std::string::npos);
        REQUIRE(down.WaitPeersDown(down_down + 1, kWait));
        REQUIRE(hub.WaitPeer(
          [&](const PeerSnapshot& peer) {
              return peer.contact == "edge-down" && peer.status == PeerLinkStatus::kConnected &&
                     peer.session_id != down_before.session_id;
          },
          kWait));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        CHECK(up.PeersDown() == up_down);
        CHECK(snapshot_of("edge-up").session_id == up_before.session_id);
        return;
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(down.PeersDown() == down_down);
    CHECK(snapshot_of("edge-down").session_id == down_before.session_id);
}

TEST_CASE("Peers reports origin, address, and RTT for both ends")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);

    CHECK(dialer.WaitPeer(
      [&](const PeerSnapshot& peer) {
          return peer.identified && peer.contact == "edge-a" && peer.origin == PeerOrigin::kDialed &&
                 peer.status == PeerLinkStatus::kConnected && peer.host == "127.0.0.1" &&
                 peer.port == listener.port() && peer.srtt_us > 0 && peer.connect_time_us > 0 &&
                 peer.session_id != 0;
      },
      kWait));
    CHECK(listener.WaitPeer(
      [&](const PeerSnapshot& peer) {
          return peer.identified && peer.contact == "edge-b" && peer.origin == PeerOrigin::kAccepted &&
                 peer.status == PeerLinkStatus::kConnected && peer.srtt_us > 0 && peer.session_id != 0;
      },
      kWait));
    CHECK(dialer.node().Peers().size() == 1);
    CHECK(listener.node().Peers().size() == 1);
}

TEST_CASE("Delegate callbacks can call back into the peer manager")
{
    // Neither side subscribes from the test thread. OnPeerTrack subscribes, OnPeerSubscribe
    // sends the object, and OnPeerUp takes a Peers() snapshot.
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    listener.SubscribeFromCallback();
    listener.SnapshotFromCallback();
    Relay dialer("edge-b", NodeType::kEdge, {}, identity);
    dialer.SubscribeFromCallback();
    dialer.SnapshotFromCallback();

    const auto added = dialer.Add("127.0.0.1", listener.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE(dialer.WaitPeersUp(1, kWait));
    REQUIRE(listener.WaitPeersUp(1, kWait));

    const auto a_track = MakeTrack("edge-a", "object");
    const auto b_track = MakeTrack("edge-b", "object");
    listener.Publish(a_track, Bytes("from-a"));
    dialer.Publish(b_track, Bytes("from-b"));

    REQUIRE(dialer.WaitPayload(PeerManager::HashTrack(a_track), kWait));
    REQUIRE(listener.WaitPayload(PeerManager::HashTrack(b_track), kWait));
    CHECK(BytesAsText(dialer.Payload(PeerManager::HashTrack(a_track))) == "from-a");
    CHECK(BytesAsText(listener.Payload(PeerManager::HashTrack(b_track))) == "from-b");
    CHECK(dialer.CallbackSnapshots() >= 1);
    CHECK(listener.CallbackSnapshots() >= 1);
}

TEST_CASE("A stream-closed callback can call back into the peer manager")
{
    const TestIdentity identity;

    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);
    subscriber.SnapshotFromCallback();

    const auto track = MakeTrack("edge-pub", "live");
    const auto hash = PeerManager::HashTrack(track);
    Exchange(publisher, track, Bytes("start"), subscriber, MakeTrack("edge-sub", "live"), Bytes("unused"));

    publisher.Send(hash, DataType::kNewStream, 2, Bytes("group-2"));
    publisher.EndGroup(hash, 2);
    REQUIRE(subscriber.WaitBytes(hash, "group-2", kWait));
    REQUIRE_MESSAGE(subscriber.WaitStreamClosedSnapshot(kWait), "OnPeerStreamClosed did not take a snapshot");

    publisher.Send(hash, DataType::kNewStream, 3, Bytes("group-3"));
    REQUIRE_MESSAGE(subscriber.WaitBytes(hash, "group-3", kWait), "subscriber stopped after the stream closed");
}

TEST_CASE("Application threads call the peer manager while the peer restarts")
{
    // Several application threads use both relays at once while one thread keeps restarting
    // the peering session. Forwarding must still work once the churn stops.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto left_track = MakeTrack("edge-left", "live");
    const auto right_track = MakeTrack("edge-right", "live");
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(left, left_track, Bytes("left-start"), right, right_track, Bytes("right-start"));

    const auto idle_track = MakeTrack("nowhere", "idle");
    const auto idle_hash = PeerManager::HashTrack(idle_track);
    std::atomic<int> restarts_ok{ 0 };
    {
        Repeat sender(
          [&](int i) {
              right.Send(right_hash, DataType::kDatagram, 100 + i, Bytes("churn"));
          },
          std::chrono::milliseconds(1));
        Repeat subscriber(
          [&](int i) {
              if (i % 2 == 0) {
                  left.Subscribe(idle_track);
              } else {
                  left.Unsubscribe(idle_hash);
              }
          },
          std::chrono::milliseconds(2));
        Repeat observer(
          [&](int) {
              (void)left.node().Peers();
              (void)right.node().Peers();
              (void)right.node().HasSubscribers(ScopeId{}, right_hash);
          },
          std::chrono::milliseconds(2));
        Repeat restarter(
          [&](int) {
              if (right.Restart("127.0.0.1", left.port()).ok) {
                  ++restarts_ok;
              }
          },
          std::chrono::milliseconds(400));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    CHECK(restarts_ok >= 3);
    REQUIRE_MESSAGE(right.WaitConnectedTo("edge-left", PeerOrigin::kDialed, kWait),
                    "right did not reconnect after the restarts stopped");
    CHECK(SendUntilReceived(right, left, right_hash, 1000000, "after-churn"));
}

TEST_CASE("Destroying a relay with a dial that cannot connect returns promptly")
{
    const TestIdentity identity;

    auto relay = std::make_unique<Relay>(
      "edge-alone",
      NodeType::kEdge,
      std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", EphemeralPort() } },
      identity);

    const auto peers = relay->node().Peers();
    REQUIRE(peers.size() == 1);
    CHECK(peers.front().origin == PeerOrigin::kDialed);
    CHECK(peers.front().status != PeerLinkStatus::kConnected);

    const auto start = std::chrono::steady_clock::now();
    relay.reset();
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(5));
}

TEST_CASE("Destroying the receiving relay while streams are in flight")
{
    const TestIdentity identity;

    auto left = std::make_unique<Relay>("edge-left", NodeType::kEdge, std::vector<std::pair<std::string, uint16_t>>{}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left->port() } }, identity);

    const auto right_track = MakeTrack("edge-right", "live");
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(
      *left, MakeTrack("edge-left", "live"), Bytes("left-start"), right, right_track, Bytes("right-start"));

    const int right_down = right.PeersDown();
    {
        Repeat sender(
          [&](int i) {
              right.Send(right_hash, DataType::kNewStream, 10 + i, Bytes("stream-object"));
              right.EndGroup(right_hash, 10 + i);
          },
          std::chrono::milliseconds(1));
        REQUIRE(left->WaitBytes(right_hash, "stream-object", kWait));
        left.reset();
        CHECK(right.WaitPeersDown(right_down + 1, kWait));
    }
    CHECK(right.node().Peers().size() == 1);
}

TEST_CASE("No data callbacks arrive after SetDelegate(nullptr) settles")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto right_track = MakeTrack("edge-right", "live");
    const auto right_hash = PeerManager::HashTrack(right_track);
    Exchange(left, MakeTrack("edge-left", "live"), Bytes("left-start"), right, right_track, Bytes("right-start"));

    CountingDelegate counter;
    left.node().SetDelegate(&counter);
    Repeat sender(
      [&](int i) {
          right.Send(right_hash, DataType::kDatagram, 10 + i, Bytes("counted"));
      },
      std::chrono::milliseconds(1));

    const auto deadline = std::chrono::steady_clock::now() + kWait;
    while (counter.data == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    REQUIRE(counter.data > 0);

    left.node().SetDelegate(nullptr);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const int settled = counter.data;
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(counter.data == settled);
}

TEST_CASE("Five relays in a full mesh deliver every track to every node")
{
    const TestIdentity identity;
    constexpr int kRelays = 5;

    std::vector<std::unique_ptr<Relay>> relays;
    for (int i = 0; i < kRelays; ++i) {
        std::vector<std::pair<std::string, uint16_t>> peers;
        for (const auto& existing : relays) {
            peers.emplace_back("127.0.0.1", existing->port());
        }
        relays.push_back(
          std::make_unique<Relay>("mesh-" + std::to_string(i), NodeType::kEdge, std::move(peers), identity));
    }

    std::vector<TrackName> tracks;
    for (int i = 0; i < kRelays; ++i) {
        tracks.push_back(MakeTrack("mesh-" + std::to_string(i), "object"));
        relays[i]->Publish(tracks[i], Bytes("from-mesh-" + std::to_string(i)));
    }

    for (int i = 0; i < kRelays; ++i) {
        for (int j = 0; j < kRelays; ++j) {
            if (i != j) {
                REQUIRE_MESSAGE(relays[i]->WaitTrack(tracks[j], kWait), "mesh-" << i << " did not learn mesh-" << j);
                relays[i]->Subscribe(tracks[j]);
            }
        }
    }

    // The publisher answers each subscribe with one datagram, which QUIC does not retransmit.
    // Resend until it arrives so a single lost datagram does not fail the test.
    const auto wait_resending = [&](int subscriber, int publisher, TrackId hash) {
        const auto deadline = std::chrono::steady_clock::now() + kWait;
        while (!relays[subscriber]->WaitPayload(hash, std::chrono::milliseconds(250))) {
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            relays[publisher]->Send(hash, DataType::kDatagram, 1, Bytes("from-mesh-" + std::to_string(publisher)));
        }
        return true;
    };

    for (int i = 0; i < kRelays; ++i) {
        for (int j = 0; j < kRelays; ++j) {
            if (i == j) {
                continue;
            }
            const auto hash = PeerManager::HashTrack(tracks[j]);
            REQUIRE_MESSAGE(wait_resending(i, j, hash), "mesh-" << i << " did not receive mesh-" << j);
            CHECK(BytesAsText(relays[i]->Payload(hash)) == "from-mesh-" + std::to_string(j));
        }
    }
}

TEST_CASE("Scopes that publish the same name reach only their own subscribers")
{
    // publisher (edge) <--dial-- via (kVia) <--dial-- subscriber (edge)
    // Scopes 1 and 2 both publish a/t on the publisher. The subscriber asks for each scope in turn.
    const TestIdentity identity;

    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", publisher.port() } }, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto track_1 = MakeTrack("a", "t", 1);
    const auto track_2 = MakeTrack("a", "t", 2);
    const auto id_1 = IdOf(track_1);
    const auto id_2 = IdOf(track_2);
    REQUIRE(id_1.hash == id_2.hash);

    publisher.Publish(track_1, Bytes("scope-1-first"));
    publisher.Publish(track_2, Bytes("scope-2-first"));
    REQUIRE_MESSAGE(subscriber.WaitTrack(track_1, kWait), "scope 1 announcement did not arrive");
    REQUIRE_MESSAGE(subscriber.WaitTrack(track_2, kWait), "scope 2 announcement did not arrive");
    CHECK_FALSE(subscriber.WaitTrack(MakeTrack("a", "t", 3), std::chrono::milliseconds(0)));

    subscriber.Subscribe(track_1);
    REQUIRE_MESSAGE(subscriber.WaitPayload(id_1, kWait), "scope 1 datagram did not arrive");
    CHECK(BytesAsText(subscriber.Payload(id_1)) == "scope-1-first");
    CHECK(publisher.SawSubscribe(id_1));
    CHECK_FALSE(publisher.SawSubscribe(id_2));
    CHECK_FALSE(subscriber.WaitPayload(id_2, std::chrono::milliseconds(500)));

    subscriber.Subscribe(track_2);
    REQUIRE_MESSAGE(subscriber.WaitPayload(id_2, kWait), "scope 2 datagram did not arrive");
    CHECK(BytesAsText(subscriber.Payload(id_2)) == "scope-2-first");
    CHECK(BytesAsText(subscriber.Payload(id_1)) == "scope-1-first");

    publisher.Send(id_1, DataType::kNewStream, 2, Bytes("scope-1-stream"));
    publisher.Send(id_2, DataType::kNewStream, 2, Bytes("scope-2-stream"));
    publisher.EndGroup(id_1, 2);
    publisher.EndGroup(id_2, 2);
    REQUIRE_MESSAGE(subscriber.WaitBytes(id_1, "scope-1-stream", kWait), "scope 1 stream did not arrive");
    REQUIRE_MESSAGE(subscriber.WaitBytes(id_2, "scope-2-stream", kWait), "scope 2 stream did not arrive");
    CHECK_FALSE(subscriber.WaitBytes(id_1, "scope-2", std::chrono::milliseconds(0)));
    CHECK_FALSE(subscriber.WaitBytes(id_2, "scope-1", std::chrono::milliseconds(0)));

    subscriber.Unsubscribe(id_1);
    REQUIRE_MESSAGE(publisher.WaitSubscribeTracks("via-mid", 1, kWait), "scope 1 egress was not withdrawn");
    publisher.Send(id_1, DataType::kDatagram, 3, Bytes("scope-1-after"));
    publisher.Send(id_2, DataType::kDatagram, 3, Bytes("scope-2-after"));
    REQUIRE_MESSAGE(subscriber.WaitBytes(id_2, "scope-2-after", kWait), "scope 2 stopped after scope 1 left");
    CHECK_FALSE(subscriber.WaitBytes(id_1, "scope-1-after", std::chrono::milliseconds(500)));
}

TEST_CASE("A local announce reports only subscribes in its own scope")
{
    // The subscribe arrives first. Each later announce reports the stored subscribes it matches
    // by namespace prefix. Subscribe callbacks run in order on one thread at a time, so when the
    // network thread is still reporting the first subscribe, it also reports the announce's after
    // Announce returns.
    const TestIdentity identity;
    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);

    const auto id_1 = IdOf(MakeTrack("a", "t", 1));
    subscriber.Subscribe(MakeTrack("a", "t", 1));
    REQUIRE_MESSAGE(publisher.WaitSubscribeCount(id_1, 1, kWait), "scope 1 subscribe did not reach the publisher");
    const auto reported = publisher.SubscribeCount(id_1);

    publisher.PublishNamespace(MakeTrack("a", "", 2));
    publisher.PublishNamespace(MakeTrack("a", "", 1));

    // The scope 1 report comes after any scope 2 report, so once it is in, a wrong one would be too.
    CHECK_MESSAGE(publisher.WaitSubscribeCount(id_1, reported + 1, kWait),
                  "the scope 1 announce did not report the stored subscribe");
    CHECK_EQ(publisher.SubscribeCount(id_1), reported + 1);
    CHECK_EQ(publisher.SubscribeCount(TrackId{ ScopeId{ 2 }, id_1.hash }), 0);
}

TEST_CASE("Namespaces with the same tuples in two scopes are separate")
{
    const TestIdentity identity;
    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);

    const auto room_1 = MakeTrack("room", "", 1);
    const auto room_2 = MakeTrack("room", "", 2);
    publisher.PublishNamespace(room_1);
    publisher.PublishNamespace(room_2);
    REQUIRE_MESSAGE(subscriber.WaitNamespace(room_1, kWait), "scope 1 namespace did not arrive");
    REQUIRE_MESSAGE(subscriber.WaitNamespace(room_2, kWait), "scope 2 namespace did not arrive");
    CHECK_FALSE(subscriber.HasNamespace(MakeTrack("room", "")));

    publisher.WithdrawNamespace(room_1);
    REQUIRE_MESSAGE(subscriber.WaitNamespaceGone(room_1, kWait), "scope 1 namespace was not withdrawn");
    CHECK(subscriber.HasNamespace(room_2));
}

TEST_CASE("OriginNodes names the publisher of a track or of the namespace over it")
{
    const TestIdentity identity;
    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", publisher.port() } }, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    const std::vector<std::uint64_t> expected{ publisher.node().LocalNodeId() };

    const auto track = MakeTrack("live", "video");
    publisher.Publish(track, Bytes("x"));
    auto namespaced = MakeTrack("room", "");
    publisher.PublishNamespace(namespaced);
    auto under = namespaced;
    under.name_space.push_back(Bytes("alice"));
    under.name = Bytes("audio");

    const auto deadline = std::chrono::steady_clock::now() + kWait;
    while (std::chrono::steady_clock::now() < deadline &&
           (subscriber.node().OriginNodes(track) != expected || subscriber.node().OriginNodes(under) != expected)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(subscriber.node().OriginNodes(track) == expected);
    CHECK(subscriber.node().OriginNodes(under) == expected);
    CHECK(via.node().OriginNodes(track) == expected);

    CHECK(publisher.node().OriginNodes(track).empty());
    CHECK(subscriber.node().OriginNodes(MakeTrack("live", "audio")).empty());
    CHECK(subscriber.node().OriginNodes(MakeTrack("room", "video", 1)).empty());
}

TEST_CASE("OriginNodes skips an empty-name track and finds the empty namespace")
{
    // An empty-name track has the same hash as its namespace but does not cover other tracks.
    const TestIdentity identity;
    Relay subscriber("edge-sub", NodeType::kEdge, {}, identity);
    Relay track_pub("edge-track", NodeType::kEdge, { { "127.0.0.1", subscriber.port() } }, identity);
    Relay root_pub("edge-root", NodeType::kEdge, { { "127.0.0.1", subscriber.port() } }, identity);

    const auto empty_name = MakeTrack("solo", "");
    track_pub.Publish(empty_name, Bytes("x"));
    REQUIRE(subscriber.WaitTrack(empty_name, kWait));
    CHECK(subscriber.node().OriginNodes(MakeTrack("solo", "video")).empty());

    TrackName root;
    root_pub.PublishNamespace(root);
    REQUIRE(subscriber.WaitNamespace(root, kWait));
    const std::vector<std::uint64_t> expected{ root_pub.node().LocalNodeId() };
    CHECK(subscriber.node().OriginNodes(MakeTrack("solo", "video")) == expected);
    CHECK(subscriber.node().OriginNodes(MakeTrack("other", "audio")) == expected);
}

TEST_CASE("A relay drops a peer that answers CONNECT with an error")
{
    const TestIdentity identity;
    RawListener accepting(identity, ConnectOkBytes("raw-ok"));
    RawListener refusing(identity, ConnectErrorBytes());
    Relay dialer(
      "edge-b", NodeType::kEdge, { { "127.0.0.1", accepting.port() }, { "127.0.0.1", refusing.port() } }, identity);

    CHECK(dialer.WaitIdentifiedPeer("raw-ok", kWait));
    CHECK(refusing.control.WaitClosed(kWait));
}

TEST_CASE("A relay refuses a dialer that offers a different ALPN")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);

    RawDialer current(identity, listener.port(), ConnectBytes("raw-current"), kAlpn);
    CHECK(listener.WaitIdentifiedPeer("raw-current", kWait));

    RawDialer released(identity, listener.port(), ConnectBytes("raw-released"), "moq-fabric");
    REQUIRE(released.control.WaitClosed(kWait));
    CHECK_EQ(released.control.PeerError(), kAlpnMismatch);
    CHECK_FALSE(listener.HasIdentifiedPeer("raw-released"));
}

TEST_CASE("Data from a session the engine no longer holds is dropped")
{
    // Teardown removes a session from the maps while its packet thread can still deliver data.
    const TestIdentity identity;
    Config config;
    config.node_id = "edge-engine";
    config.node_type = NodeType::kEdge;
    config.listen_port = EphemeralPort();
    config.tls_cert_filename = identity.cert();
    config.tls_key_filename = identity.key();
    config.logger = spdlog::default_logger();
    Engine engine(config);

    const auto data = std::make_shared<const std::vector<uint8_t>>(Bytes("orphan"));
    const DataHeader header(1, 0xabc, DataType::kNewStream);
    CHECK_NOTHROW(engine.ForwardPeerData(12345, true, 3, header, data, 0, SendFlags{ true, false }));
}

TEST_CASE("A node channel crosses a via and finishes cleanly")
{
    // left (edge) <--dial-- via (kVia) <--dial-- right (edge). No track is announced or subscribed.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto left_id = left.node().LocalNodeId();
    const auto opened = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);
    CHECK(opened.channel_id != 0);

    CHECK(right.SendChannel(opened.channel_id, "hello ") == NodeChannelStatus::kOk);
    CHECK(right.SendChannel(opened.channel_id, "channel") == NodeChannelStatus::kOk);
    CHECK(right.node().CloseNodeChannel(opened.channel_id) == NodeChannelStatus::kOk);

    const auto inbound = left.WaitChannelText("hello channel", kWait);
    REQUIRE_MESSAGE(inbound.has_value(), "left did not receive the channel bytes");
    const auto info = left.Inbound(*inbound);
    CHECK(info.source == right.node().LocalNodeId());
    CHECK(info.type == DataType::kAppData);
    CHECK(info.opens == 1);

    const auto closed = left.WaitChannelClosed(*inbound, kWait);
    REQUIRE_MESSAGE(closed.has_value(), "left did not see the channel finish");
    CHECK(closed->node_id == right.node().LocalNodeId());
    CHECK_FALSE(closed->reset);

    CHECK(via.InboundChannelCount() == 0);
    // The sender closed the channel itself, so it gets no callback and the id is gone.
    CHECK_FALSE(right.WaitChannelClosed(opened.channel_id, std::chrono::milliseconds(200)).has_value());
    CHECK(right.SendChannel(opened.channel_id, "late") == NodeChannelStatus::kErrorNotFound);
    CHECK(right.node().CloseNodeChannel(opened.channel_id) == NodeChannelStatus::kErrorNotFound);
}

TEST_CASE("A receiver closes a node channel from its first data callback")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    std::atomic<int> close_status{ -1 };
    std::atomic<std::uint64_t> inbound_id{ 0 };
    std::atomic<std::size_t> first_bytes{ 0 };
    listener.OnChannelOpen([&](std::uint64_t channel_id) {
        inbound_id = channel_id;
        first_bytes = listener.Inbound(channel_id).bytes.size();
        close_status = static_cast<int>(listener.node().CloseNodeChannel(channel_id));
    });
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);

    const auto opened = dialer.OpenChannel(listener.node().LocalNodeId(), DataType::kAppData, 0, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);
    // The receiver can close on the header alone, and that close can arrive before this send.
    const auto hello = dialer.SendChannel(opened.channel_id, "hello");
    CHECK((hello == NodeChannelStatus::kOk || hello == NodeChannelStatus::kErrorNotFound));

    REQUIRE_MESSAGE(dialer.WaitChannelClosed(opened.channel_id, kWait).has_value(),
                    "the close from the first callback did not stop the sender");
    CHECK(close_status.load() == static_cast<int>(NodeChannelStatus::kOk));
    CHECK(dialer.SendChannel(opened.channel_id, " more") == NodeChannelStatus::kErrorNotFound);

    // The first callback may carry only the header. Nothing after it is delivered.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto inbound = listener.Inbound(inbound_id.load());
    CHECK_MESSAGE(inbound.bytes.size() == first_bytes.load(), "the receiver got bytes after it closed the channel");
    CHECK(inbound.opens == 1);
    CHECK(listener.node().CloseNodeChannel(inbound_id.load()) == NodeChannelStatus::kErrorNotFound);
    CHECK_FALSE(listener.WaitChannelClosed(inbound_id.load(), std::chrono::milliseconds(100)).has_value());
}

TEST_CASE("A relay drops malformed datagrams and keeps the peer")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    RawDialer raw(identity, listener.port(), ConnectBytes("raw-bad-dgram"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-bad-dgram", kWait));
    const auto down = listener.PeersDown();

    // Each header names a type whose fields do not fit in its length, a type a datagram does not
    // carry, or an unknown type.
    const std::vector<std::vector<uint8_t>> bad_headers{
        { 2, static_cast<uint8_t>(DataType::kAppData) },
        { 2, static_cast<uint8_t>(DataType::kNewStream) },
        { 2, static_cast<uint8_t>(DataType::kDatagram) },
        { 2, 0x7f },
        { 1 },
    };
    for (const auto& header : bad_headers) {
        raw.SendDatagram(header);
    }

    // The raw dialer's answer does not wait on the relay's packet thread.
    RawDialer next(identity, listener.port(), ConnectBytes("raw-next"), kAlpn);
    CHECK_MESSAGE(next.control.WaitAnswered(kWait), "the relay did not answer a CONNECT after the bad datagrams");
    CHECK(listener.HasIdentifiedPeer("raw-bad-dgram"));
    CHECK(listener.PeersDown() == down);
}

TEST_CASE("A relay drops a peer whose node channel header is too short")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    RawDialer raw(identity, listener.port(), ConnectBytes("raw-short-channel"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-short-channel", kWait));
    const auto down = listener.PeersDown();

    const std::vector<uint8_t> header{ 2, static_cast<uint8_t>(DataType::kAppData) };
    raw.SendStream(header);

    CHECK_MESSAGE(listener.WaitPeersDown(down + 1, kWait), "the relay kept the peer after a short channel header");
}

TEST_CASE("Two node channels to one node are separate streams")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);

    const auto target = listener.node().LocalNodeId();
    const auto first = dialer.OpenChannel(target, DataType::kAppData, 0, kWait);
    REQUIRE(first.status == NodeChannelStatus::kOk);
    const auto second = dialer.OpenChannel(target, DataType::kControlSignaling, 0, kWait);
    REQUIRE(second.status == NodeChannelStatus::kOk);
    CHECK(first.channel_id != second.channel_id);

    CHECK(dialer.SendChannel(first.channel_id, "first") == NodeChannelStatus::kOk);
    CHECK(dialer.SendChannel(second.channel_id, "second") == NodeChannelStatus::kOk);

    const auto in_first = listener.WaitChannelText("first", kWait);
    const auto in_second = listener.WaitChannelText("second", kWait);
    REQUIRE(in_first.has_value());
    REQUIRE(in_second.has_value());
    CHECK(*in_first != *in_second);
    CHECK(listener.Inbound(*in_first).type == DataType::kAppData);
    CHECK(listener.Inbound(*in_second).type == DataType::kControlSignaling);

    CHECK(dialer.node().CloseNodeChannel(first.channel_id, /*reset=*/true) == NodeChannelStatus::kOk);
    const auto reset = listener.WaitChannelClosed(*in_first, kWait);
    REQUIRE(reset.has_value());
    CHECK(reset->reset);

    // The other channel to the same node is still open.
    CHECK(dialer.SendChannel(second.channel_id, " more") == NodeChannelStatus::kOk);
    REQUIRE(listener.WaitChannelText("second more", kWait).has_value());
    CHECK_FALSE(listener.WaitChannelClosed(*in_second, std::chrono::milliseconds(100)).has_value());
}

TEST_CASE("Closing a node channel on the receiver resets it on the sender through a via")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto opened = left.OpenChannel(right.node().LocalNodeId(), DataType::kControlSignaling, 0, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);
    CHECK(left.SendChannel(opened.channel_id, "ping") == NodeChannelStatus::kOk);

    const auto inbound = right.WaitChannelText("ping", kWait);
    REQUIRE(inbound.has_value());
    CHECK(right.node().CloseNodeChannel(*inbound) == NodeChannelStatus::kOk);

    const auto closed = left.WaitChannelClosed(opened.channel_id, kWait);
    REQUIRE_MESSAGE(closed.has_value(), "the stop on the receiver did not reach the sender");
    CHECK(closed->node_id == right.node().LocalNodeId());
    CHECK(closed->reset);
    CHECK(left.SendChannel(opened.channel_id, "pong") == NodeChannelStatus::kErrorNotFound);

    // The receiver closed it, so it gets no callback for its own close.
    CHECK_FALSE(right.WaitChannelClosed(*inbound, std::chrono::milliseconds(200)).has_value());
}

TEST_CASE("Node channel data that misses its TTL resets the channel")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);

    const auto opened = dialer.OpenChannel(listener.node().LocalNodeId(), DataType::kAppData, 1, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);

    // Far more than the stream flow-control window can carry in one millisecond.
    auto bulk = std::make_shared<const std::vector<uint8_t>>(8u << 20, 0x5a);
    // On a slow host the header alone can miss the TTL, which resets the channel before this send.
    const auto sent = dialer.node().SendToNodeChannel(opened.channel_id, bulk);
    CHECK((sent == NodeChannelStatus::kOk || sent == NodeChannelStatus::kErrorNotFound));

    const auto closed = dialer.WaitChannelClosed(opened.channel_id, kWait);
    REQUIRE_MESSAGE(closed.has_value(), "the sender did not reset the channel after its TTL");
    CHECK(closed->node_id == listener.node().LocalNodeId());
    CHECK(closed->reset);
    CHECK(dialer.SendChannel(opened.channel_id, "late") == NodeChannelStatus::kErrorNotFound);
}

TEST_CASE("Node channel calls report bad arguments")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);
    REQUIRE(dialer.WaitConnectedTo("edge-a", PeerOrigin::kDialed, kWait));

    auto& node = dialer.node();
    const auto target = listener.node().LocalNodeId();
    for (const auto type : { DataType::kDatagram, DataType::kNewStream, DataType::kExistingStream }) {
        CHECK(node.CreateNodeChannel(target, type, 1, 0).status == NodeChannelStatus::kErrorInvalidDataType);
    }
    CHECK(node.CreateNodeChannel(node.LocalNodeId(), DataType::kAppData, 1, 0).status ==
          NodeChannelStatus::kErrorNoRoute);
    CHECK(node.CreateNodeChannel(0x1234, DataType::kAppData, 1, 0).status == NodeChannelStatus::kErrorNoRoute);
    CHECK(node.CloseNodeChannel(999999) == NodeChannelStatus::kErrorNotFound);
    CHECK(dialer.SendChannel(999999, "x") == NodeChannelStatus::kErrorNotFound);
}

namespace {

    struct DeliveredChannel
    {
        std::uint64_t channel_id{ 0 };
        std::uint64_t inbound_id{ 0 };
    };

    /// Opens channels until one delivers its bytes. A channel opened while a relay on the path is
    /// still rebuilding its forwarding can lose them, so a single attempt is not enough after churn.
    std::optional<DeliveredChannel> OpenUntilDelivered(Relay& sender, Relay& receiver, std::string_view prefix)
    {
        const auto target = receiver.node().LocalNodeId();
        const auto deadline = std::chrono::steady_clock::now() + kWait;
        for (int attempt = 0; std::chrono::steady_clock::now() < deadline; ++attempt) {
            const auto opened = sender.OpenChannel(target, DataType::kAppData, 0, kWait);
            if (opened.status != NodeChannelStatus::kOk) {
                return std::nullopt;
            }
            const auto text = std::string(prefix) + "-" + std::to_string(attempt);
            sender.SendChannel(opened.channel_id, text);
            if (const auto inbound = receiver.WaitChannelText(text, std::chrono::milliseconds(300))) {
                return DeliveredChannel{ opened.channel_id, *inbound };
            }
            sender.node().CloseNodeChannel(opened.channel_id, /*reset=*/true);
        }
        return std::nullopt;
    }

    bool WaitPublishesAtLeast(Relay& relay,
                              const std::string& contact,
                              std::uint64_t minimum,
                              std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (relay.Publishes(contact) < minimum && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return relay.Publishes(contact) >= minimum;
    }

} // namespace

TEST_CASE("A node channel crosses two vias both ways")
{
    // a (edge) <-- via-1 <-- via-2 <-- b (edge)
    const TestIdentity identity;

    Relay a("edge-a", NodeType::kEdge, {}, identity);
    Relay via1("via-1", NodeType::kVia, { { "127.0.0.1", a.port() } }, identity);
    Relay via2("via-2", NodeType::kVia, { { "127.0.0.1", via1.port() } }, identity);
    Relay b("edge-b", NodeType::kEdge, { { "127.0.0.1", via2.port() } }, identity);
    const auto a_id = a.node().LocalNodeId();
    const auto b_id = b.node().LocalNodeId();

    SUBCASE("the sender finishes it")
    {
        const auto opened = b.OpenChannel(a_id, DataType::kAppData, 0, kWait);
        REQUIRE(opened.status == NodeChannelStatus::kOk);
        CHECK(b.SendChannel(opened.channel_id, "over ") == NodeChannelStatus::kOk);
        CHECK(b.SendChannel(opened.channel_id, "two vias") == NodeChannelStatus::kOk);
        CHECK(b.node().CloseNodeChannel(opened.channel_id) == NodeChannelStatus::kOk);

        const auto inbound = a.WaitChannelText("over two vias", kWait);
        REQUIRE_MESSAGE(inbound.has_value(), "a did not receive the channel bytes over three hops");
        CHECK(a.Inbound(*inbound).source == b_id);
        CHECK(a.Inbound(*inbound).opens == 1);
        const auto closed = a.WaitChannelClosed(*inbound, kWait);
        REQUIRE_MESSAGE(closed.has_value(), "the finish did not cross both vias");
        CHECK(closed->node_id == b_id);
        CHECK_FALSE(closed->reset);
    }

    SUBCASE("the receiver stops it")
    {
        const auto opened = a.OpenChannel(b_id, DataType::kControlSignaling, 0, kWait);
        REQUIRE(opened.status == NodeChannelStatus::kOk);
        CHECK(a.SendChannel(opened.channel_id, "ping") == NodeChannelStatus::kOk);

        const auto inbound = b.WaitChannelText("ping", kWait);
        REQUIRE_MESSAGE(inbound.has_value(), "b did not receive the channel bytes over three hops");
        CHECK(b.node().CloseNodeChannel(*inbound) == NodeChannelStatus::kOk);

        const auto closed = a.WaitChannelClosed(opened.channel_id, kWait);
        REQUIRE_MESSAGE(closed.has_value(), "the stop on the receiver did not cross both vias");
        CHECK(closed->node_id == b_id);
        CHECK(closed->reset);
        CHECK(a.SendChannel(opened.channel_id, "pong") == NodeChannelStatus::kErrorNotFound);
    }

    CHECK(via1.InboundChannelCount() == 0);
    CHECK(via2.InboundChannelCount() == 0);
}

TEST_CASE("Restarting a session on a node channel's path resets both ends")
{
    // left --dial--> via <--dial-- right, with a channel from right to left. One edge restarts its
    // session to the via. Both ends see a reset, and a new channel reaches left once the path is back.
    const TestIdentity identity;

    Relay via("via-mid", NodeType::kVia, {}, identity);
    Relay left("edge-left", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    const auto left_id = left.node().LocalNodeId();
    const auto right_id = right.node().LocalNodeId();

    const auto opened = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);
    CHECK(right.SendChannel(opened.channel_id, "before") == NodeChannelStatus::kOk);
    const auto inbound = left.WaitChannelText("before", kWait);
    REQUIRE(inbound.has_value());

    SUBCASE("the sender restarts its session to the via")
    {
        // Right loses the session that carries the channel.
        const auto restarted = right.Restart("127.0.0.1", via.port());
        REQUIRE_MESSAGE(restarted.ok, restarted.message);
    }
    SUBCASE("the target restarts its session to the via")
    {
        // The via loses its egress while its session from right stays up. It has to stop the sender.
        const auto restarted = left.Restart("127.0.0.1", via.port());
        REQUIRE_MESSAGE(restarted.ok, restarted.message);
    }

    const auto sender_closed = right.WaitChannelClosed(opened.channel_id, kWait);
    REQUIRE_MESSAGE(sender_closed.has_value(), "the sender was not told the channel closed");
    CHECK(sender_closed->node_id == left_id);
    CHECK(sender_closed->reset);
    CHECK(right.SendChannel(opened.channel_id, "late") == NodeChannelStatus::kErrorNotFound);

    const auto target_closed = left.WaitChannelClosed(*inbound, kWait);
    REQUIRE_MESSAGE(target_closed.has_value(), "the target was not told the channel closed");
    CHECK(target_closed->node_id == right_id);
    CHECK(target_closed->reset);

    const auto restored = OpenUntilDelivered(right, left, "after");
    REQUIRE_MESSAGE(restored.has_value(), "a new channel did not reach left after the restart");
    CHECK(right.node().CloseNodeChannel(restored->channel_id) == NodeChannelStatus::kOk);
    const auto finished = left.WaitChannelClosed(restored->inbound_id, kWait);
    REQUIRE_MESSAGE(finished.has_value(), "the new channel did not finish");
    CHECK_FALSE(finished->reset);
    CHECK(via.InboundChannelCount() == 0);
}

TEST_CASE("Dropping the via resets node channels at both ends in both directions")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    auto via = std::make_unique<Relay>("via-mid",
                                       NodeType::kVia,
                                       std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } },
                                       identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via->port() } }, identity);
    const auto left_id = left.node().LocalNodeId();
    const auto right_id = right.node().LocalNodeId();

    const auto to_left = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
    const auto to_right = left.OpenChannel(right_id, DataType::kAppData, 0, kWait);
    REQUIRE(to_left.status == NodeChannelStatus::kOk);
    REQUIRE(to_right.status == NodeChannelStatus::kOk);
    CHECK(right.SendChannel(to_left.channel_id, "to-left") == NodeChannelStatus::kOk);
    CHECK(left.SendChannel(to_right.channel_id, "to-right") == NodeChannelStatus::kOk);
    const auto at_left = left.WaitChannelText("to-left", kWait);
    const auto at_right = right.WaitChannelText("to-right", kWait);
    REQUIRE(at_left.has_value());
    REQUIRE(at_right.has_value());

    via.reset();

    for (const auto& [relay, id, peer] : { std::tuple{ &right, to_left.channel_id, left_id },
                                           std::tuple{ &left, *at_left, right_id },
                                           std::tuple{ &left, to_right.channel_id, right_id },
                                           std::tuple{ &right, *at_right, left_id } }) {
        const auto closed = relay->WaitChannelClosed(id, kWait);
        REQUIRE_MESSAGE(closed.has_value(), "channel " << id << " was not closed when the via went away");
        CHECK(closed->node_id == peer);
        CHECK(closed->reset);
    }
}

TEST_CASE("An open node channel stays on its path when a direct peer comes up")
{
    // left <-- via <-- right, with a channel from right to left. Right then dials left directly.
    // The open channel stays on the via. The next channel uses the direct peer and survives the via
    // going away.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    auto via = std::make_unique<Relay>("via-mid",
                                       NodeType::kVia,
                                       std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } },
                                       identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via->port() } }, identity);
    const auto left_id = left.node().LocalNodeId();

    const auto old_path = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
    REQUIRE(old_path.status == NodeChannelStatus::kOk);
    CHECK(right.SendChannel(old_path.channel_id, "old-a") == NodeChannelStatus::kOk);
    const auto old_inbound = left.WaitChannelText("old-a", kWait);
    REQUIRE(old_inbound.has_value());
    CHECK(left.Publishes("edge-right") == 0);

    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE(right.WaitConnectedTo("edge-left", PeerOrigin::kDialed, kWait));

    // Left counts a channel SNS against the session it arrived on.
    std::optional<std::uint64_t> direct;
    const auto deadline = std::chrono::steady_clock::now() + kWait;
    while (!direct && std::chrono::steady_clock::now() < deadline) {
        const auto opened = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
        REQUIRE(opened.status == NodeChannelStatus::kOk);
        if (WaitPublishesAtLeast(left, "edge-right", 1, std::chrono::seconds(1))) {
            direct = opened.channel_id;
        } else {
            right.node().CloseNodeChannel(opened.channel_id, /*reset=*/true);
        }
    }
    REQUIRE_MESSAGE(direct.has_value(), "no new channel took the direct peer");

    CHECK(right.SendChannel(old_path.channel_id, "old-b") == NodeChannelStatus::kOk);
    REQUIRE_MESSAGE(left.WaitChannelText("old-aold-b", kWait).has_value(), "the open channel stopped on the via");
    CHECK(right.SendChannel(*direct, "new-a") == NodeChannelStatus::kOk);
    const auto new_inbound = left.WaitChannelText("new-a", kWait);
    REQUIRE_MESSAGE(new_inbound.has_value(), "the new channel did not arrive on the direct peer");

    via.reset();

    const auto old_closed = right.WaitChannelClosed(old_path.channel_id, kWait);
    REQUIRE_MESSAGE(old_closed.has_value(), "the channel on the via was not reset at the sender");
    CHECK(old_closed->reset);
    const auto old_target = left.WaitChannelClosed(*old_inbound, kWait);
    REQUIRE_MESSAGE(old_target.has_value(), "the channel on the via was not reset at the target");
    CHECK(old_target->reset);

    CHECK(right.SendChannel(*direct, "new-b") == NodeChannelStatus::kOk);
    REQUIRE_MESSAGE(left.WaitChannelText("new-anew-b", kWait).has_value(),
                    "the direct channel did not survive losing the via");
    CHECK_FALSE(right.WaitChannelClosed(*direct, std::chrono::milliseconds(200)).has_value());
    CHECK_FALSE(left.WaitChannelClosed(*new_inbound, std::chrono::milliseconds(200)).has_value());
}

TEST_CASE("A node channel opened from a data callback sends what was queued before its stream opened")
{
    // a --dial--> hub --dial--> b. Hub forwards a's channel to b from inside OnPeerChannelData.
    // That callback runs on hub's listener thread, and the session to b has its own thread, so the
    // stream opens later. The sends and the close made in the callback wait for it.
    const TestIdentity identity;

    Relay b("edge-b", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, { { "127.0.0.1", b.port() } }, identity);
    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));
    const auto b_id = b.node().LocalNodeId();
    const auto hub_id = hub.node().LocalNodeId();

    std::promise<std::vector<NodeChannelStatus>> forwarded;
    std::atomic<bool> once{ false };
    hub.OnChannelData([&](std::uint64_t, const std::string& bytes) {
        if (bytes != "hello" || once.exchange(true)) {
            return;
        }
        auto& node = hub.node();
        const auto out = node.CreateNodeChannel(b_id, DataType::kAppData, 5, 0);
        std::vector<NodeChannelStatus> statuses{ out.status };
        statuses.push_back(hub.SendChannel(out.channel_id, "relayed "));
        statuses.push_back(hub.SendChannel(out.channel_id, bytes));
        statuses.push_back(node.CloseNodeChannel(out.channel_id));
        forwarded.set_value(std::move(statuses));
    });

    Relay a("edge-a", NodeType::kEdge, { { "127.0.0.1", hub.port() } }, identity);
    const auto opened = a.OpenChannel(hub_id, DataType::kAppData, 0, kWait);
    REQUIRE(opened.status == NodeChannelStatus::kOk);
    CHECK(a.SendChannel(opened.channel_id, "hello") == NodeChannelStatus::kOk);

    auto statuses = forwarded.get_future();
    REQUIRE_MESSAGE(statuses.wait_for(kWait) == std::future_status::ready, "hub did not see a's channel");
    for (const auto status : statuses.get()) {
        CHECK(status == NodeChannelStatus::kOk);
    }

    const auto inbound = b.WaitChannelText("relayed hello", kWait);
    REQUIRE_MESSAGE(inbound.has_value(), "b did not receive what hub queued before the stream opened");
    CHECK(b.Inbound(*inbound).source == hub_id);
    const auto closed = b.WaitChannelClosed(*inbound, kWait);
    REQUIRE_MESSAGE(closed.has_value(), "the close queued before the stream opened did not reach b");
    CHECK_FALSE(closed->reset);
}

TEST_CASE("A burst of short node channels through a via all arrive and finish")
{
    // Each channel is opened, written, and finished without waiting. The first ones can reach the
    // via before the SNS that tells it where to send them.
    const TestIdentity identity;
    constexpr int kChannels = 40;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    const auto left_id = left.node().LocalNodeId();
    const auto right_id = right.node().LocalNodeId();

    for (int i = 0; i < kChannels; ++i) {
        const auto opened = right.OpenChannel(left_id, DataType::kAppData, 0, kWait);
        REQUIRE(opened.status == NodeChannelStatus::kOk);
        CHECK(right.SendChannel(opened.channel_id, "burst-" + std::to_string(i)) == NodeChannelStatus::kOk);
        CHECK(right.node().CloseNodeChannel(opened.channel_id) == NodeChannelStatus::kOk);
    }

    for (int i = 0; i < kChannels; ++i) {
        const auto text = "burst-" + std::to_string(i);
        const auto inbound = left.WaitChannelText(text, kWait);
        REQUIRE_MESSAGE(inbound.has_value(), text << " did not arrive");
        CHECK(left.Inbound(*inbound).source == right_id);
        const auto closed = left.WaitChannelClosed(*inbound, kWait);
        REQUIRE_MESSAGE(closed.has_value(), text << " did not finish");
        CHECK_FALSE(closed->reset);
    }
    CHECK(left.InboundChannelCount() == kChannels);
    CHECK(via.InboundChannelCount() == 0);
}

TEST_CASE("A node channel SNS is reused while it lingers and withdrawn after")
{
    const TestIdentity identity;

    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);
    REQUIRE(listener.WaitConnectedTo("edge-b", PeerOrigin::kAccepted, kWait));
    const auto target = listener.node().LocalNodeId();
    const auto before = listener.Publishes("edge-b");

    for (const auto* text : { "first", "second" }) {
        const auto opened = dialer.OpenChannel(target, DataType::kAppData, 0, kWait);
        REQUIRE(opened.status == NodeChannelStatus::kOk);
        CHECK(dialer.SendChannel(opened.channel_id, text) == NodeChannelStatus::kOk);
        const auto inbound = listener.WaitChannelText(text, kWait);
        REQUIRE(inbound.has_value());
        CHECK_MESSAGE(listener.Publishes("edge-b") == before + 1, text << " did not use the one channel SNS");
        CHECK(dialer.node().CloseNodeChannel(opened.channel_id) == NodeChannelStatus::kOk);
        REQUIRE(listener.WaitChannelClosed(*inbound, kWait).has_value());
    }

    // Past one check interval, well inside the linger.
    std::this_thread::sleep_for(std::chrono::seconds(3));
    CHECK_MESSAGE(listener.Publishes("edge-b") == before + 1, "the SNS was withdrawn before its linger ended");
    CHECK_MESSAGE(listener.WaitPublishes("edge-b", before, std::chrono::seconds(15)),
                  "the SNS was not withdrawn after its linger");
}

TEST_CASE("A relay survives a control message whose length wraps the size check")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);

    RawDialer attacker(identity, listener.port(), ConnectBytes("raw-wrap"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-wrap", kWait));

    // Version 1, type 11 (SNS withdrawn), length 0xFFFFFFFF. 7 + length wraps to 6 in 32 bits.
    const std::vector<uint8_t> wrapping{ 0x01, 0x00, 0x0B, 0xFF, 0xFF, 0xFF, 0xFF };
    attacker.SendControl(wrapping);

    // Peers() waits on the relay's packet thread. The raw dialer's answer does not.
    RawDialer next(identity, listener.port(), ConnectBytes("raw-next"), kAlpn);
    CHECK_MESSAGE(next.control.WaitAnswered(kWait), "the relay did not answer a CONNECT after the bad input");
}

TEST_CASE("A relay survives a datagram shorter than its header length")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);

    RawDialer attacker(identity, listener.port(), ConnectBytes("raw-dgram"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-dgram", kWait));

    // The header length byte claims 255 bytes.
    const std::vector<uint8_t> datagram{ 0xFF };
    attacker.SendDatagram(datagram);

    // Peers() waits on the relay's packet thread. The raw dialer's answer does not.
    RawDialer next(identity, listener.port(), ConnectBytes("raw-next"), kAlpn);
    CHECK_MESSAGE(next.control.WaitAnswered(kWait), "the relay did not answer a CONNECT after the bad input");
}

TEST_CASE("A relay drops a peer whose stream does not start with a new stream header")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);

    RawDialer attacker(identity, listener.port(), ConnectBytes("raw-stream"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-stream", kWait));
    const auto down = listener.PeersDown();

    // Header length 2, type existing stream. The relay rewrites an sns_id at offset 2 of a new stream.
    const std::vector<uint8_t> header{ 0x02, 0x01 };
    attacker.SendStream(header);

    CHECK_MESSAGE(listener.WaitPeersDown(down + 1, kWait), "the relay kept the peer after a bad stream header");
}

TEST_CASE("A relay drops a peer that announces an oversized control message")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);

    RawDialer attacker(identity, listener.port(), ConnectBytes("raw-large"), kAlpn);
    REQUIRE(listener.WaitIdentifiedPeer("raw-large", kWait));
    const auto down = listener.PeersDown();

    // Version 1, type 11 (SNS withdrawn), length 0x7FFFFFF0. The length does not wrap the size check.
    const std::vector<uint8_t> header{ 0x01, 0x00, 0x0B, 0x7F, 0xFF, 0xFF, 0xF0 };
    attacker.SendControl(header);

    CHECK_MESSAGE(listener.WaitPeersDown(down + 1, kWait), "the relay kept a peer that announced 2 GiB of control data");
}

TEST_CASE("Announces arrive from a peer whose first dial failed")
{
    const TestIdentity identity;
    const TestIdentity hub_identity;

    Relay b("edge-b", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, {}, hub_identity);

    // The dial throws while the certificate is missing. The check thread redials the peer later.
    const std::filesystem::path cert = hub_identity.cert();
    const auto hidden = cert.string() + ".hidden";
    std::filesystem::rename(cert, hidden);
    (void)hub.Add("127.0.0.1", b.port());
    const bool dial_failed =
      hub.WaitPeer([](const PeerSnapshot& peer) { return peer.status == PeerLinkStatus::kDisconnected; }, kWait);
    std::filesystem::rename(hidden, cert);
    REQUIRE(dial_failed);

    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));
    const auto track = MakeTrack("edge-b", "after-redial");
    b.Publish(track, Bytes("after"));
    CHECK(hub.WaitTrack(track, kWait));
}

TEST_CASE("Sending on a connection while another thread stops its endpoint is safe")
{
    // Each round dials a port without a listener, so the endpoint and its packet thread exist
    // but the handshake does not complete. Senders post work while the test thread stops the
    // endpoint. Work posted after the loop exits must not hold the connection.
    const TestIdentity identity;
    const auto port = EphemeralPort();
    const std::vector<uint8_t> payload = Bytes("race");
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    int rounds = 0;
    int kept_alive = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        std::shared_ptr<QuicConnection> connection;
        try {
            connection = QuicEndpoint::Dial(identity.cert(), identity.key(), "127.0.0.1", port, {});
        } catch (const std::runtime_error&) {
            // A dial can fail to bind its IPv6 socket after its IPv4 socket (#78).
            continue;
        }
        REQUIRE(connection);
        connection->Start();

        std::atomic<int> ready{ 0 };
        std::atomic<bool> stop{ false };
        std::vector<std::thread> senders;
        for (int i = 0; i < 3; ++i) {
            senders.emplace_back([&] {
                ++ready;
                while (!stop) {
                    connection->SendDatagram(payload);
                    connection->Post([] {});
                }
            });
        }
        while (ready < 3) {
            std::this_thread::yield();
        }
        connection->StopEndpoint();
        stop = true;
        for (auto& sender : senders) {
            sender.join();
        }

        std::weak_ptr<QuicConnection> weak = connection;
        connection.reset();
        if (!weak.expired()) {
            ++kept_alive;
        }
        ++rounds;
    }
    INFO("rounds: " << rounds);
    CHECK(kept_alive == 0);
}

TEST_CASE("A close that times out does not keep the connection alive after its endpoint stops")
{
    // The packet thread blocks after it runs the close, so the flush wait in Close() times out.
    // StopEndpoint runs on another thread meanwhile, so the packet loop exits before the
    // close-flush hook runs again.
    const TestIdentity identity;
    auto connection = QuicEndpoint::Dial(identity.cert(), identity.key(), "127.0.0.1", EphemeralPort(), {});
    REQUIRE(connection);
    connection->Start();

    std::atomic<bool> release_first{ false };
    std::atomic<bool> release_second{ false };
    auto block_until = [](std::atomic<bool>& flag) {
        return [&flag] {
            while (!flag) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        };
    };

    connection->Post(block_until(release_first));
    std::thread closer([&] { connection->Close(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    connection->Post(block_until(release_second));
    release_first = true;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    std::thread stopper([&] { connection->StopEndpoint(); });
    closer.join();
    release_second = true;
    stopper.join();

    std::weak_ptr<QuicConnection> weak = connection;
    connection.reset();
    CHECK(weak.expired());
}

TEST_CASE("A dialed endpoint publishes its network thread id to the dialing thread")
{
    // Dial runs its setup through QuicEndpoint::Run, which calls OnNetworkThread on this thread.
    // Run under ThreadSanitizer to see a race.
    const TestIdentity identity;
    const auto port = EphemeralPort();
    auto listener =
      QuicEndpoint::Listen(identity.cert(), identity.key(), port, [](const std::shared_ptr<QuicConnection>&) {});

    for (int i = 0; i < 3; ++i) {
        auto connection = QuicEndpoint::Dial(identity.cert(), identity.key(), "127.0.0.1", port, {});
        REQUIRE(connection != nullptr);
        connection->Close();
        connection->StopEndpoint();
    }
    listener->Shutdown();
}

TEST_CASE("A delegate can remove a dialed peer from OnPeerUp")
{
    // OnPeerUp for a dialed peer runs on that dial's own packet thread.
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, {}, identity);
    const auto port = listener.port();
    dialer.AdminFromNextPeerUp([port](PeerManager& peers) { return peers.RemovePeer("127.0.0.1", port); });

    const auto down = listener.PeersDown();
    const auto added = dialer.Add("127.0.0.1", port);
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(dialer.WaitPeersUp(1, kWait), "OnPeerUp did not return from RemovePeer");

    const auto removed = dialer.AdminFromCallback();
    REQUIRE(removed.has_value());
    CHECK_MESSAGE(removed->ok, removed->message);
    CHECK(dialer.node().Peers().empty());
    CHECK_MESSAGE(listener.WaitPeersDown(down + 1, kWait), "the listener did not see the removed peer close");
}

TEST_CASE("A delegate can restart a dialed peer from OnPeerUp")
{
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, {}, identity);
    const auto port = listener.port();
    dialer.AdminFromNextPeerUp([port](PeerManager& peers) { return peers.RestartPeer("127.0.0.1", port); });

    const auto added = dialer.Add("127.0.0.1", port);
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(dialer.WaitPeersUp(1, kWait), "OnPeerUp did not return from RestartPeer");

    const auto restarted = dialer.AdminFromCallback();
    REQUIRE(restarted.has_value());
    CHECK_MESSAGE(restarted->ok, restarted->message);
    CHECK_MESSAGE(dialer.WaitPeersUp(2, kWait), "the restarted peer did not come back up");

    const auto track = MakeTrack("edge-a", "after-restart");
    listener.Publish(track, Bytes("after"));
    CHECK(dialer.WaitTrack(track, kWait));
}

namespace {

    /// Threads in this process, or -1 where the platform does not report them.
    int ProcessThreads()
    {
#if defined(__APPLE__)
        thread_act_array_t threads = nullptr;
        mach_msg_type_number_t count = 0;
        if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
            return -1;
        }
        for (mach_msg_type_number_t i = 0; i < count; ++i) {
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
        vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads), count * sizeof(thread_act_t));
        return static_cast<int>(count);
#else
        std::error_code ec;
        const std::filesystem::directory_iterator tasks("/proc/self/task", ec);
        if (ec) {
            return -1;
        }
        int count = 0;
        for (const auto& entry : tasks) {
            (void)entry;
            ++count;
        }
        return count;
#endif
    }

} // namespace

TEST_CASE("A dialed peer that refuses every connection can be restarted while the check thread redials it")
{
    // The far side does not speak this ALPN, so each dial closes right away and the check thread
    // redials the session while two application threads keep restarting it. Each reconnect has to
    // replace and stop the previous dial, so every dial thread is gone once the relay is destroyed.
    const TestIdentity identity;

    const auto refuser_port = EphemeralPort();
    auto refuser = QuicEndpoint::Listen(
      identity.cert(), identity.key(), refuser_port, [](const std::shared_ptr<QuicConnection>&) {}, "moq-fabric-other");

    // The first relay starts any threads that the runtime creates once per process.
    {
        Relay warmup("edge-warmup", NodeType::kEdge, { { "127.0.0.1", refuser_port } }, identity);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const int threads_before = ProcessThreads();

    {
        Relay dialer("edge-dialer", NodeType::kEdge, { { "127.0.0.1", refuser_port } }, identity);
        Repeat restarter([&](int) { (void)dialer.Restart("127.0.0.1", refuser_port); }, std::chrono::milliseconds(3));
        Repeat second_restarter([&](int) { (void)dialer.Restart("127.0.0.1", refuser_port); },
                                std::chrono::milliseconds(3));
        std::this_thread::sleep_for(std::chrono::milliseconds(4500));
    }

    if (threads_before >= 0) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (ProcessThreads() > threads_before && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(ProcessThreads() <= threads_before);
    }
    refuser->Shutdown();
}

TEST_CASE("Announces from one peer are processed while another dialed peer restarts")
{
    // edge-b <--dial-- hub --dial--> edge-c. Announces from b run AnnounceInfoReceived on hub's
    // session thread for b while the application thread rekeys hub's session to c.
    const TestIdentity identity;

    Relay b("edge-b", NodeType::kEdge, {}, identity);
    Relay c("edge-c", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, { { "127.0.0.1", b.port() }, { "127.0.0.1", c.port() } }, identity);
    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));
    REQUIRE(hub.WaitConnectedTo("edge-c", PeerOrigin::kDialed, kWait));

    const auto track = MakeTrack("edge-b", "flapping");
    {
        Repeat announcer(
          [&](int i) {
              if (i % 2 == 0) {
                  b.Publish(track, Bytes("flap"));
              } else {
                  b.node().Withdraw(track, Announcement::kTrack);
              }
          },
          std::chrono::milliseconds(1));
        Repeat restarter([&](int) { (void)hub.Restart("127.0.0.1", c.port()); }, std::chrono::milliseconds(2));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    b.Publish(track, Bytes("flap"));
    CHECK(hub.WaitTrack(track, kWait));
}

TEST_CASE("The application subscribes and announces while a dialed peer restarts")
{
    // hub --dial--> edge-b and hub --dial--> edge-c. Subscribe, Unsubscribe and Announce on hub walk
    // its session maps while restarting c rekeys hub's dialed session to it.
    const TestIdentity identity;

    Relay b("edge-b", NodeType::kEdge, {}, identity);
    Relay c("edge-c", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, { { "127.0.0.1", b.port() }, { "127.0.0.1", c.port() } }, identity);
    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));
    REQUIRE(hub.WaitConnectedTo("edge-c", PeerOrigin::kDialed, kWait));

    const auto wanted = MakeTrack("elsewhere", "churn");
    const auto wanted_hash = PeerManager::HashTrack(wanted);
    const auto published = MakeTrack("edge-hub", "churn");
    {
        Repeat subscriber(
          [&](int i) {
              if (i % 2 == 0) {
                  hub.Subscribe(wanted);
              } else {
                  hub.Unsubscribe(wanted_hash);
              }
          },
          std::chrono::milliseconds(1));
        Repeat announcer(
          [&](int i) {
              if (i % 2 == 0) {
                  hub.Publish(published, Bytes("churn"));
              } else {
                  hub.node().Withdraw(published, Announcement::kTrack);
              }
          },
          std::chrono::milliseconds(1));
        Repeat restarter([&](int) { (void)hub.Restart("127.0.0.1", c.port()); }, std::chrono::milliseconds(2));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    REQUIRE(hub.WaitConnectedTo("edge-c", PeerOrigin::kDialed, kWait));
    const auto track = MakeTrack("edge-hub", "after-churn");
    hub.Publish(track, Bytes("after"));
    CHECK(b.WaitTrack(track, kWait));
    CHECK(c.WaitTrack(track, kWait));
}

TEST_CASE("OnPeerDown reports the id of each session that went down while both sides restart")
{
    // A delegate pairs OnPeerUp and OnPeerDown by session id. Restarting both ends at once closes
    // the dialer's connection from the peer while the dialer replaces it.
    const TestIdentity identity;

    Relay listener("edge-listener", NodeType::kEdge, {}, identity);
    Relay dialer("edge-dialer", NodeType::kEdge, { { "127.0.0.1", listener.port() } }, identity);
    REQUIRE(dialer.WaitConnectedTo("edge-listener", PeerOrigin::kDialed, kWait));
    {
        Repeat dial_side([&](int) { (void)dialer.Restart("127.0.0.1", listener.port()); },
                         std::chrono::milliseconds(3));
        Repeat listen_side([&](int) { (void)listener.Restart("127.0.0.1", 0); }, std::chrono::milliseconds(5));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    CHECK(dialer.PeerDownsWithoutId() == 0);
    CHECK(listener.PeerDownsWithoutId() == 0);

    REQUIRE(dialer.WaitConnectedTo("edge-listener", PeerOrigin::kDialed, kWait));
    REQUIRE(listener.WaitConnectedTo("edge-dialer", PeerOrigin::kAccepted, kWait));
    const auto connected = [](Relay& relay) {
        std::set<std::uint64_t> ids;
        for (const auto& peer : relay.node().Peers()) {
            if (peer.status == PeerLinkStatus::kConnected) {
                ids.insert(peer.session_id);
            }
        }
        return ids;
    };
    const auto settled = [&](Relay& relay) {
        const auto deadline = std::chrono::steady_clock::now() + kWait;
        while (std::chrono::steady_clock::now() < deadline) {
            if (relay.SessionsUp() == connected(relay)) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    };
    const auto describe = [&](Relay& relay) {
        std::ostringstream out;
        out << "up:";
        for (const auto id : relay.SessionsUp()) {
            out << ' ' << id;
        }
        out << " connected:";
        for (const auto id : connected(relay)) {
            out << ' ' << id;
        }
        return out.str();
    };
    CHECK_MESSAGE(settled(dialer), "dialer delegate does not match its sessions, ", describe(dialer));
    CHECK_MESSAGE(settled(listener), "listener delegate does not match its sessions, ", describe(listener));
}
