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

        /// Calls RemovePeer(host, port) from inside the next OnPeerUp.
        void RemoveFromNextPeerUp(const std::string& host, uint16_t port)
        {
            std::lock_guard lock(app_.mu);
            app_.remove_on_up = { host, port };
        }

        /// Result of the RemovePeer call made from OnPeerUp.
        std::optional<PeerAdminResult> RemovedFromCallback()
        {
            std::lock_guard lock(app_.mu);
            return app_.removed_on_up;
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
            std::function<void(bool)> on_subscribe_change;
            std::map<TrackId, std::vector<uint8_t>> published;
            std::map<TrackId, std::vector<uint8_t>> received;
            std::map<TrackId, std::vector<std::vector<uint8_t>>> history;
            std::vector<TrackName> tracks;
            std::vector<TrackName> namespaces;
            std::map<TrackId, int> subscribes;
            std::atomic<bool> subscribe_on_track{ false };
            std::atomic<bool> snapshot_on_up{ false };
            int callback_snapshots{ 0 };
            int stream_closed_snapshots{ 0 };
            std::function<void(std::uint64_t)> on_data;
            std::optional<std::pair<std::string, uint16_t>> remove_on_up;
            std::optional<PeerAdminResult> removed_on_up;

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

            void OnPeerUp(std::uint64_t) override
            {
                std::optional<std::pair<std::string, uint16_t>> remove;
                {
                    std::lock_guard lock(mu);
                    remove.swap(remove_on_up);
                }
                if (remove && peers != nullptr) {
                    auto result = peers->RemovePeer(remove->first, remove->second);
                    std::lock_guard lock(mu);
                    removed_on_up = std::move(result);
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

            void OnPeerStreamClosed(std::uint64_t, ScopeId, std::uint64_t, std::uint64_t, bool) override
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

            void OnPeerDown(std::uint64_t) override
            {
                {
                    std::lock_guard lock(mu);
                    ++peers_down;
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

            void OnPeerData(std::uint64_t,
                            ScopeId scope_id,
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

        REQUIRE_MESSAGE(left.WaitPayload(right_hash, kWait), "timed out waiting for the right-hand object");
        REQUIRE_MESSAGE(right.WaitPayload(left_hash, kWait), "timed out waiting for the left-hand object");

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
        void OnPeerData(std::uint64_t,
                        ScopeId,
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

    for (int i = 0; i < kRelays; ++i) {
        for (int j = 0; j < kRelays; ++j) {
            if (i == j) {
                continue;
            }
            const auto hash = PeerManager::HashTrack(tracks[j]);
            REQUIRE_MESSAGE(relays[i]->WaitPayload(hash, kWait), "mesh-" << i << " did not receive mesh-" << j);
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
    // by namespace prefix, on the calling thread, before Announce returns.
    const TestIdentity identity;
    Relay publisher("edge-pub", NodeType::kEdge, {}, identity);
    Relay subscriber("edge-sub", NodeType::kEdge, { { "127.0.0.1", publisher.port() } }, identity);

    const auto id_1 = IdOf(MakeTrack("a", "t", 1));
    subscriber.Subscribe(MakeTrack("a", "t", 1));
    REQUIRE_MESSAGE(publisher.WaitSubscribeCount(id_1, 1, kWait), "scope 1 subscribe did not reach the publisher");
    const auto reported = publisher.SubscribeCount(id_1);

    publisher.PublishNamespace(MakeTrack("a", "", 2));
    CHECK_EQ(publisher.SubscribeCount(id_1), reported);
    CHECK_EQ(publisher.SubscribeCount(TrackId{ ScopeId{ 2 }, id_1.hash }), 0);

    publisher.PublishNamespace(MakeTrack("a", "", 1));
    CHECK_EQ(publisher.SubscribeCount(id_1), reported + 1);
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

TEST_CASE("A delegate can remove a dialed peer from OnPeerUp")
{
    // OnPeerUp for a dialed peer runs on that dial's own packet thread.
    const TestIdentity identity;
    Relay listener("edge-a", NodeType::kEdge, {}, identity);
    Relay dialer("edge-b", NodeType::kEdge, {}, identity);
    dialer.RemoveFromNextPeerUp("127.0.0.1", listener.port());

    const auto added = dialer.Add("127.0.0.1", listener.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(dialer.WaitPeersUp(1, kWait), "OnPeerUp did not return from RemovePeer");

    const auto removed = dialer.RemovedFromCallback();
    REQUIRE(removed.has_value());
    CHECK_MESSAGE(removed->ok, removed->message);
    CHECK(dialer.node().Peers().empty());
}

TEST_CASE("Sending on a connection while another thread stops its endpoint is safe")
{
    // Each round dials a port without a listener, so the endpoint and its packet thread exist
    // but the handshake does not complete. Senders post work while the test thread stops the
    // endpoint. Work posted after the loop exits is not run, and it holds the connection.
    const TestIdentity identity;
    const auto port = EphemeralPort();
    const std::vector<uint8_t> payload = Bytes("race");
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    int rounds = 0;
    int kept_alive = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        auto connection = QuicEndpoint::Dial(identity.cert(), identity.key(), "127.0.0.1", port, {});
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

namespace {

    /// An engine that the test calls directly. It dials every port in `ports`. The tests do not
    /// dial it, so RestartPeer and SetPeerMetric match only the one dialed session.
    class EngineNode
    {
      public:
        EngineNode(const std::string& node_id,
                   NodeType type,
                   const std::vector<std::uint16_t>& ports,
                   const TestIdentity& identity)
        {
            static std::atomic<int> logger_seq{ 0 };

            Config config;
            config.node_id = node_id;
            config.node_type = type;
            config.listen_port = EphemeralPort();
            for (const auto port : ports) {
                config.peers.emplace_back("127.0.0.1", port);
            }
            config.tls_cert_filename = identity.cert();
            config.tls_key_filename = identity.key();
            config.check_interval_ms = 2000;
            logger_ = spdlog::stdout_color_mt("itest-engine-" + node_id + "-" + std::to_string(logger_seq.fetch_add(1)));
            logger_->set_level(spdlog::level::warn);
            config.logger = logger_;
            engine_ = std::make_unique<Engine>(config);
        }

        ~EngineNode()
        {
            engine_.reset();
            spdlog::drop(logger_->name());
        }

        EngineNode(const EngineNode&) = delete;
        EngineNode& operator=(const EngineNode&) = delete;

        Engine& engine() { return *engine_; }

        /// Session id of the connected peer named `contact`, or 0 when it does not connect in time.
        std::uint64_t WaitSession(const std::string& contact)
        {
            const auto deadline = std::chrono::steady_clock::now() + kWait;
            while (std::chrono::steady_clock::now() < deadline) {
                for (const auto& peer : engine_->Peers()) {
                    if (peer.identified && peer.contact == contact && peer.status == PeerLinkStatus::kConnected) {
                        return peer.session_id;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return 0;
        }

      private:
        std::shared_ptr<spdlog::logger> logger_;
        std::unique_ptr<Engine> engine_;
    };

    /// Threads in this process, or -1 where /proc is not available.
    int ProcessThreads()
    {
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
    }

} // namespace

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

TEST_CASE("A reconnecting peer receives the tables while the application announces and subscribes")
{
    // Each restart reconnects hub to b, and hub runs ForwardingBaseSyncPeer on the new session's
    // thread. The application thread adds and removes announces and subscribes at the same time.
    const TestIdentity identity;

    Relay b("edge-b", NodeType::kEdge, {}, identity);
    Relay hub("edge-hub", NodeType::kEdge, { { "127.0.0.1", b.port() } }, identity);
    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));

    // A large table keeps each sync iterating for longer.
    for (int i = 0; i < 200; ++i) {
        hub.Publish(MakeTrack("edge-hub", "steady-" + std::to_string(i)), Bytes("steady"));
        hub.Subscribe(MakeTrack("elsewhere", "steady-" + std::to_string(i)));
    }

    {
        Repeat tables(
          [&](int i) {
              const auto published = MakeTrack("edge-hub", "churn-" + std::to_string(i % 50));
              const auto wanted = MakeTrack("elsewhere", "churn-" + std::to_string(i % 50));
              if ((i / 50) % 2 == 0) {
                  hub.Publish(published, Bytes("churn"));
                  hub.Subscribe(wanted);
              } else {
                  hub.node().Withdraw(published, Announcement::kTrack);
                  hub.Unsubscribe(PeerManager::HashTrack(wanted));
              }
          },
          std::chrono::milliseconds(1));
        Repeat restarter([&](int) { (void)hub.Restart("127.0.0.1", b.port()); }, std::chrono::milliseconds(20));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    REQUIRE(hub.WaitConnectedTo("edge-b", PeerOrigin::kDialed, kWait));
    CHECK(b.WaitTrack(MakeTrack("edge-hub", "steady-199"), kWait));
}

TEST_CASE("Data stashed for an ingress peer is kept while that peer's subscribe node sets change")
{
    // edge-pub <--dial-- hub --dial--> edge-sub. Edge-sub subscribes to and leaves 50 tracks at
    // a time, so edge-pub sends hub bursts of SNS messages and hub runs SnsReceived, which calls
    // TakePending on edge-pub's session thread. Another thread forwards data from edge-pub with
    // subscribe node sets that hub does not know, which stashes it on that same session. Each set
    // is new, so each stash inserts a map node.
    const TestIdentity identity;

    Relay pub("edge-pub", NodeType::kEdge, {}, identity);
    Relay sub("edge-sub", NodeType::kEdge, {}, identity);
    EngineNode hub("via-hub", NodeType::kVia, { pub.port(), sub.port() }, identity);

    const auto pub_session = hub.WaitSession("edge-pub");
    REQUIRE(pub_session != 0);
    REQUIRE(hub.WaitSession("edge-sub") != 0);

    constexpr int kTracks = 50;
    std::vector<TrackName> tracks;
    for (int i = 0; i < kTracks; ++i) {
        tracks.push_back(MakeTrack("edge-pub", "live-" + std::to_string(i)));
        pub.Publish(tracks.back(), Bytes("start"));
    }
    for (const auto& track : tracks) {
        REQUIRE(sub.WaitTrack(track, kWait));
    }

    const auto hash = PeerManager::HashTrack(tracks.front());
    const auto data = std::make_shared<const std::vector<uint8_t>>(Bytes("unrouted"));
    {
        Repeat stasher(
          [&](int i) {
              const DataHeader header(0x10000 + i, hash, DataType::kDatagram);
              hub.engine().ForwardPeerData(pub_session, false, 0, header, data, 0, SendFlags{ false, false });
          },
          std::chrono::milliseconds(1));
        Repeat toggler(
          [&](int i) {
              for (const auto& track : tracks) {
                  if (i % 2 == 0) {
                      sub.Subscribe(track);
                  } else {
                      sub.Unsubscribe(PeerManager::HashTrack(track));
                  }
              }
          },
          std::chrono::milliseconds(20));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    for (const auto& track : tracks) {
        sub.Subscribe(track);
    }
    CHECK(SendUntilReceived(pub, sub, hash, 1000, "after-toggles"));
}

TEST_CASE("Restarting one peer while the best path to a subscriber moves keeps the subscribe node sets")
{
    // edge-pub <--dial-- hub --dial--> edge-sub, and hub --dial--> via-alt --dial--> edge-sub.
    // Toggling hub's metric to edge-sub moves the best path between the direct session and
    // via-alt, so MovePeerEgress moves each of edge-pub's subscribe node sets between them.
    // Restarting a peer that does not answer runs RetireSession, which walks every other
    // session's peer subscribe node sets. That peer has not connected, so RetireSession does
    // not send to those sessions first.
    const TestIdentity identity;

    Relay pub("edge-pub", NodeType::kEdge, {}, identity);
    Relay sub("edge-sub", NodeType::kEdge, {}, identity);
    Relay alt("via-alt", NodeType::kVia, { { "127.0.0.1", sub.port() } }, identity);
    const auto absent_port = EphemeralPort();
    EngineNode hub("via-hub", NodeType::kVia, { pub.port(), sub.port(), alt.port(), absent_port }, identity);

    REQUIRE(hub.WaitSession("edge-pub") != 0);
    REQUIRE(hub.WaitSession("edge-sub") != 0);
    REQUIRE(hub.WaitSession("via-alt") != 0);

    // Each track has its own subscribe node set, so more tracks make each move and each walk longer.
    constexpr int kTracks = 50;
    std::vector<TrackName> tracks;
    for (int i = 0; i < kTracks; ++i) {
        tracks.push_back(MakeTrack("edge-pub", "live-" + std::to_string(i)));
        pub.Publish(tracks.back(), Bytes("start"));
    }
    for (const auto& track : tracks) {
        REQUIRE(sub.WaitTrack(track, kWait));
        sub.Subscribe(track);
    }
    for (const auto& track : tracks) {
        REQUIRE(sub.WaitPayload(PeerManager::HashTrack(track), kWait));
    }
    const auto hash = PeerManager::HashTrack(tracks.front());

    {
        Repeat mover(
          [&](int i) { (void)hub.engine().SetPeerMetric("127.0.0.1", sub.port(), i % 2 == 0 ? 1000 : 1); },
          std::chrono::milliseconds(2));
        Repeat restarter([&](int) { (void)hub.engine().RestartPeer("127.0.0.1", absent_port); },
                         std::chrono::milliseconds(2));
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }

    (void)hub.engine().SetPeerMetric("127.0.0.1", sub.port(), 1);
    CHECK(SendUntilReceived(pub, sub, hash, 1000, "after-moves"));
}

TEST_CASE("A dialed peer that refuses every connection can be restarted while the check thread redials it")
{
    // The far side does not speak this ALPN, so each dial closes right away and the check thread
    // redials the session while the application thread keeps restarting it. Each reconnect has to
    // replace and close the previous dial, so every dial thread is gone once the relay is destroyed.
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
        Repeat restarter([&](int) { (void)dialer.Restart("127.0.0.1", refuser_port); },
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

TEST_CASE("A dialed endpoint publishes its network thread id to the dialing thread")
{
    // Dial runs its setup through QuicEndpoint::Run, which calls OnNetworkThread on this thread.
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
