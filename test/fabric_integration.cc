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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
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

    TrackName MakeNestedTrack(const std::vector<std::string_view>& tuples, std::string_view track)
    {
        TrackName name;
        for (const auto tuple : tuples) {
            name.name_space.push_back({ tuple.begin(), tuple.end() });
        }
        name.name.assign(track.begin(), track.end());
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

    std::shared_ptr<const std::vector<uint8_t>> SharedBytes(std::string_view text)
    {
        return std::make_shared<const std::vector<uint8_t>>(Bytes(text));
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
              uint16_t port = 0,
              std::uint32_t request_timeout_ms = 5000)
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
            config.request_timeout_ms = request_timeout_ms;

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

        void AnswerTrackStatusWith(const TrackStatusOk& ok)
        {
            std::lock_guard lock(app_.mu);
            app_.status_reply = App::Reply::kAnswer;
            app_.status_ok = ok;
        }

        void RejectTrackStatusWith(const RequestError& error)
        {
            std::lock_guard lock(app_.mu);
            app_.status_reply = App::Reply::kReject;
            app_.status_error = error;
        }

        void IgnoreTrackStatus()
        {
            std::lock_guard lock(app_.mu);
            app_.status_reply = App::Reply::kIgnore;
        }

        int TrackStatusRequests(const TrackName& name)
        {
            std::lock_guard lock(app_.mu);
            return static_cast<int>(std::count_if(app_.status_requests.begin(),
                                                  app_.status_requests.end(),
                                                  [&](const TrackName& entry) { return SameTrack(entry, name); }));
        }

        PeerRequest LastTrackStatusRequest()
        {
            std::lock_guard lock(app_.mu);
            return app_.last_status_request;
        }

        bool WaitTrackStatusRequest(const TrackName& name, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                return std::any_of(app_.status_requests.begin(),
                                   app_.status_requests.end(),
                                   [&](const TrackName& entry) { return SameTrack(entry, name); });
            });
        }

        std::optional<TrackStatusOk> WaitTrackStatusOk(std::uint64_t request_id, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return app_.status_answers.contains(request_id); })) {
                return std::nullopt;
            }
            return app_.status_answers.at(request_id);
        }

        std::optional<RequestError> WaitRequestError(std::uint64_t request_id, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return app_.request_errors.contains(request_id); })) {
                return std::nullopt;
            }
            return app_.request_errors.at(request_id);
        }

        struct ReceivedFetch
        {
            PeerRequest request;
            TrackName name;
            FetchParams params;
        };

        std::optional<ReceivedFetch> WaitPeerFetch(std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return !app_.peer_fetches.empty(); })) {
                return std::nullopt;
            }
            return app_.peer_fetches.front();
        }

        bool WaitFetchCancel(const PeerRequest& request, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                return std::find(app_.fetch_cancels.begin(), app_.fetch_cancels.end(), request) !=
                       app_.fetch_cancels.end();
            });
        }

        std::optional<std::pair<FetchOk, Encoding>> WaitFetchOk(std::uint64_t request_id,
                                                                std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return app_.fetch_oks.contains(request_id); })) {
                return std::nullopt;
            }
            return app_.fetch_oks.at(request_id);
        }

        bool WaitFetchBytes(std::uint64_t request_id, std::string_view text, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                const auto it = app_.fetch_bytes.find(request_id);
                return it != app_.fetch_bytes.end() && it->second == text;
            });
        }

        std::optional<bool> WaitFetchEnd(std::uint64_t request_id, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            if (!app_.cv.wait_for(lock, timeout, [&] { return app_.fetch_ends.contains(request_id); })) {
                return std::nullopt;
            }
            return app_.fetch_ends.at(request_id);
        }

        std::optional<bool> FetchEnd(std::uint64_t request_id)
        {
            std::lock_guard lock(app_.mu);
            const auto it = app_.fetch_ends.find(request_id);
            if (it == app_.fetch_ends.end()) {
                return std::nullopt;
            }
            return it->second;
        }

        std::string FetchBytes(std::uint64_t request_id)
        {
            std::lock_guard lock(app_.mu);
            const auto it = app_.fetch_bytes.find(request_id);
            return it == app_.fetch_bytes.end() ? std::string{} : it->second;
        }

        std::vector<std::string> FetchEvents(std::uint64_t request_id)
        {
            std::lock_guard lock(app_.mu);
            const auto it = app_.fetch_events.find(request_id);
            return it == app_.fetch_events.end() ? std::vector<std::string>{} : it->second;
        }

        /// OnPeerFetchOk sleeps this long before it records the answer.
        void DelayFetchOk(std::chrono::milliseconds delay)
        {
            std::lock_guard lock(app_.mu);
            app_.fetch_ok_delay = delay;
        }

        /// True once OnPeerFetchOk has started for the request, before its delay.
        bool WaitFetchOkStarted(std::uint64_t request_id, std::chrono::milliseconds timeout)
        {
            std::unique_lock lock(app_.mu);
            return app_.cv.wait_for(lock, timeout, [&] {
                return std::find(app_.fetch_ok_started.begin(), app_.fetch_ok_started.end(), request_id) !=
                       app_.fetch_ok_started.end();
            });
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

            enum class Reply
            {
                kAnswer,
                kReject,
                kIgnore,
            };
            Reply status_reply{ Reply::kAnswer };
            TrackStatusOk status_ok;
            RequestError status_error;
            std::vector<TrackName> status_requests;
            PeerRequest last_status_request;
            std::map<std::uint64_t, TrackStatusOk> status_answers;
            std::map<std::uint64_t, RequestError> request_errors;

            std::vector<ReceivedFetch> peer_fetches;
            std::vector<PeerRequest> fetch_cancels;
            std::map<std::uint64_t, std::pair<FetchOk, Encoding>> fetch_oks;
            std::map<std::uint64_t, std::string> fetch_bytes;
            std::map<std::uint64_t, bool> fetch_ends;
            std::map<std::uint64_t, std::vector<std::string>> fetch_events;
            std::chrono::milliseconds fetch_ok_delay{ 0 };
            std::vector<std::uint64_t> fetch_ok_started;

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

            void OnPeerSubscribe(const TrackName& name, std::uint64_t track_hash, const SubscribeParams&) override
            {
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
                {
                    std::lock_guard lock(mu);
                    const TrackId track{ scope_id, track_hash };
                    received[track] = *data;
                    history[track].push_back(*data);
                }
                cv.notify_all();
            }

            void OnPeerTrackStatus(const PeerRequest& request, const TrackName& name) override
            {
                Reply reply{ Reply::kIgnore };
                TrackStatusOk ok;
                RequestError error;
                {
                    std::lock_guard lock(mu);
                    status_requests.push_back(name);
                    last_status_request = request;
                    reply = status_reply;
                    ok = status_ok;
                    error = status_error;
                }
                if (peers != nullptr && reply == Reply::kAnswer) {
                    peers->AnswerTrackStatus(request, ok);
                } else if (peers != nullptr && reply == Reply::kReject) {
                    peers->RejectRequest(request, error);
                }
                cv.notify_all();
            }

            void OnPeerTrackStatusOk(std::uint64_t request_id, const TrackStatusOk& ok) override
            {
                {
                    std::lock_guard lock(mu);
                    status_answers[request_id] = ok;
                }
                cv.notify_all();
            }

            void OnPeerRequestError(std::uint64_t request_id, const RequestError& error) override
            {
                {
                    std::lock_guard lock(mu);
                    request_errors[request_id] = error;
                    fetch_events[request_id].push_back("error");
                }
                cv.notify_all();
            }

            void OnPeerFetch(const PeerRequest& request, const TrackName& name, const FetchParams& params) override
            {
                {
                    std::lock_guard lock(mu);
                    peer_fetches.push_back(ReceivedFetch{ request, name, params });
                }
                cv.notify_all();
            }

            void OnPeerFetchCancel(const PeerRequest& request) override
            {
                {
                    std::lock_guard lock(mu);
                    fetch_cancels.push_back(request);
                }
                cv.notify_all();
            }

            void OnPeerFetchOk(std::uint64_t request_id, const FetchOk& ok, Encoding encoding) override
            {
                std::chrono::milliseconds delay{ 0 };
                {
                    std::lock_guard lock(mu);
                    delay = fetch_ok_delay;
                    fetch_ok_started.push_back(request_id);
                }
                cv.notify_all();
                std::this_thread::sleep_for(delay);
                {
                    std::lock_guard lock(mu);
                    fetch_oks[request_id] = { ok, encoding };
                    fetch_events[request_id].push_back("ok");
                }
                cv.notify_all();
            }

            void OnPeerFetchData(std::uint64_t request_id, std::shared_ptr<const std::vector<uint8_t>> data) override
            {
                {
                    std::lock_guard lock(mu);
                    fetch_bytes[request_id] += BytesAsText(*data);
                    fetch_events[request_id].push_back("data");
                }
                cv.notify_all();
            }

            void OnPeerFetchEnd(std::uint64_t request_id, bool reset) override
            {
                {
                    std::lock_guard lock(mu);
                    fetch_ends[request_id] = reset;
                    fetch_events[request_id].push_back("end");
                }
                cv.notify_all();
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

        RawControl control;

      private:
        std::shared_ptr<QuicConnection> connection_;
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

TEST_CASE("A track status request crosses a via to the publisher and back")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.AnswerTrackStatusWith(TrackStatusOk{
      GroupOrder::kDescending, Location{ 7, 3 }, { TrackProperty{ 0x3, 0, { 'h', 'i' }, true } } });
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    const auto ok = left.WaitTrackStatusOk(*request_id, kWait);
    REQUIRE_MESSAGE(ok.has_value(), "left did not receive the track status");
    CHECK(ok->group_order == GroupOrder::kDescending);
    REQUIRE(ok->largest.has_value());
    CHECK_EQ(ok->largest->group, 7);
    CHECK_EQ(ok->largest->object, 3);
    REQUIRE_EQ(ok->properties.size(), 1);
    CHECK_EQ(ok->properties[0].type, 0x3);
    CHECK_EQ(ok->properties[0].bytes, std::vector<uint8_t>{ 'h', 'i' });
    CHECK(ok->properties[0].immutable);

    CHECK_EQ(right.TrackStatusRequests(track), 1);
    CHECK_EQ(via.TrackStatusRequests(track), 0);
}

TEST_CASE("A track status request goes to the track's own announce before a covering namespace")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    // The namespace publisher is the nearer node, so only the exact-match rule sends the second request on.
    const auto name_space = MakeTrack("live", "");
    const auto track = MakeTrack("live", "camera");
    via.PublishNamespace(name_space);
    REQUIRE_MESSAGE(left.WaitNamespace(name_space, kWait), "left did not learn the namespace");

    const auto first = left.node().RequestTrackStatus(track);
    REQUIRE(first.has_value());
    REQUIRE_MESSAGE(left.WaitTrackStatusOk(*first, kWait).has_value(), "the namespace publisher did not answer");
    CHECK_EQ(via.TrackStatusRequests(track), 1);

    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track announce");

    const auto second = left.node().RequestTrackStatus(track);
    REQUIRE(second.has_value());
    REQUIRE_MESSAGE(left.WaitTrackStatusOk(*second, kWait).has_value(), "the track publisher did not answer");
    CHECK_EQ(right.TrackStatusRequests(track), 1);
    CHECK_EQ(via.TrackStatusRequests(track), 1);
}

TEST_CASE("A track status request goes to the longest covering namespace")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto shorter = MakeNestedTrack({ "live" }, "");
    const auto longer = MakeNestedTrack({ "live", "east" }, "");
    const auto track = MakeNestedTrack({ "live", "east" }, "camera");
    via.PublishNamespace(shorter);
    right.PublishNamespace(longer);
    REQUIRE_MESSAGE(left.WaitNamespace(shorter, kWait), "left did not learn the shorter namespace");
    REQUIRE_MESSAGE(left.WaitNamespace(longer, kWait), "left did not learn the longer namespace");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(left.WaitTrackStatusOk(*request_id, kWait).has_value(), "the longer namespace did not answer");
    CHECK_EQ(right.TrackStatusRequests(track), 1);
    CHECK_EQ(via.TrackStatusRequests(track), 0);
}

TEST_CASE("A rejected track status request carries the publisher's code and reason")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.RejectTrackStatusWith(RequestError{ 0x10, "track ended" });
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "left did not receive the rejection");
    CHECK_EQ(error->code, 0x10);
    CHECK_EQ(error->reason, "track ended");
}

TEST_CASE("A track status request times out when the publisher does not answer")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 500);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.IgnoreTrackStatus();
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(right.WaitTrackStatusRequest(track, kWait), "right did not receive the request");
    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the request did not time out");
    CHECK_EQ(error->code, kRequestTimeout);
}

TEST_CASE("A track status request fails when the publisher leaves")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 60000);
    auto right = std::make_unique<Relay>("edge-right",
                                         NodeType::kEdge,
                                         std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } },
                                         identity);

    const auto track = MakeTrack("edge-right", "live");
    right->IgnoreTrackStatus();
    right->Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(right->WaitTrackStatusRequest(track, kWait), "right did not receive the request");
    right.reset();

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the request did not fail after the publisher left");
    CHECK_EQ(error->code, kRequestInternalError);
}

TEST_CASE("A track status request stays in its scope and skips this node")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto scoped = MakeTrack("edge-right", "live", 1);
    right.Publish(scoped, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(scoped, kWait), "left did not learn the scoped track");

    CHECK_FALSE(left.node().RequestTrackStatus(MakeTrack("edge-right", "live")).has_value());
    CHECK_FALSE(left.node().RequestTrackStatus(MakeTrack("edge-right", "other", 1)).has_value());
    CHECK_FALSE(right.node().RequestTrackStatus(scoped).has_value());

    const auto request_id = left.node().RequestTrackStatus(scoped);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(left.WaitTrackStatusOk(*request_id, kWait).has_value(), "the scoped publisher did not answer");
    CHECK_EQ(right.TrackStatusRequests(scoped), 1);
}

TEST_CASE("A track status request reaches the publisher of the empty namespace")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto everything = MakeNestedTrack({}, "");
    right.PublishNamespace(everything);
    REQUIRE_MESSAGE(left.WaitNamespace(everything, kWait), "left did not learn the empty namespace");

    const auto track = MakeTrack("live", "camera");
    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(left.WaitTrackStatusOk(*request_id, kWait).has_value(), "the empty namespace did not answer");
    CHECK_EQ(right.TrackStatusRequests(track), 1);
}

TEST_CASE("A track status answer after the deadline reports a timeout")
{
    // The check thread sweeps once a second, so the late answer arrives before the sweep.
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 200);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.IgnoreTrackStatus();
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().RequestTrackStatus(track);
    REQUIRE(request_id.has_value());
    REQUIRE_MESSAGE(right.WaitTrackStatusRequest(track, kWait), "right did not receive the request");
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    right.node().AnswerTrackStatus(right.LastTrackStatusRequest(), TrackStatusOk{});

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the late answer was not reported as a timeout");
    CHECK_EQ(error->code, kRequestTimeout);
    CHECK_FALSE(left.WaitTrackStatusOk(*request_id, std::chrono::milliseconds(0)).has_value());
}

TEST_CASE("A fetch crosses a via and delivers the answer, the bytes, and the end")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay via("via-mid", NodeType::kVia, { { "127.0.0.1", left.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");
    CHECK_FALSE(left.node().Fetch(MakeTrack("edge-right", "other"), FetchParams{}).has_value());

    FetchParams params;
    params.priority = 5;
    params.group_order = GroupOrder::kDescending;
    params.start = Location{ 1, 0 };
    params.end = Location{ 3, 1 };
    const auto request_id = left.node().Fetch(track, params);
    REQUIRE(request_id.has_value());

    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");
    CHECK(SameTrack(received->name, track));
    CHECK_EQ(received->params.priority, 5);
    CHECK(received->params.group_order == GroupOrder::kDescending);
    CHECK_EQ(received->params.start.group, 1);
    CHECK_EQ(received->params.end.group, 3);
    CHECK_EQ(received->params.end.object, 1);

    FetchOk ok;
    ok.end_of_track = true;
    ok.end = Location{ 3, 1 };
    ok.properties = { TrackProperty{ 0x2, 1500, {}, false } };
    right.node().AcceptFetch(received->request, ok);
    CHECK(right.node().SendFetchData(received->request, SharedBytes("one-")));
    CHECK(right.node().SendFetchData(received->request, SharedBytes("two")));
    right.node().EndFetch(received->request);
    CHECK_FALSE(right.node().SendFetchData(received->request, SharedBytes("late")));

    const auto end = left.WaitFetchEnd(*request_id, kWait);
    REQUIRE_MESSAGE(end.has_value(), "left did not see the fetch stream end");
    CHECK_FALSE(*end);
    CHECK_EQ(left.FetchBytes(*request_id), "one-two");

    const auto answer = left.WaitFetchOk(*request_id, kWait);
    REQUIRE_MESSAGE(answer.has_value(), "left did not receive FETCH_OK");
    CHECK(answer->first.end_of_track);
    CHECK_EQ(answer->first.end.group, 3);
    CHECK_EQ(answer->first.end.object, 1);
    REQUIRE_EQ(answer->first.properties.size(), 1);
    CHECK_EQ(answer->first.properties[0].type, 0x2);
    CHECK_EQ(answer->first.properties[0].value, 1500);
    CHECK(answer->second == Encoding::kMoqt18);
}

TEST_CASE("A FETCH_OK can arrive after the fetch stream ends")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    CHECK(right.node().SendFetchData(received->request, SharedBytes("cached")));
    right.node().EndFetch(received->request);
    const auto end = left.WaitFetchEnd(*request_id, kWait);
    REQUIRE_MESSAGE(end.has_value(), "left did not see the fetch stream end");
    CHECK_FALSE(*end);
    CHECK_EQ(left.FetchBytes(*request_id), "cached");

    FetchOk ok;
    ok.end = Location{ 9, 4 };
    right.node().AcceptFetch(received->request, ok);
    const auto answer = left.WaitFetchOk(*request_id, kWait);
    REQUIRE_MESSAGE(answer.has_value(), "left did not receive the late FETCH_OK");
    CHECK_EQ(answer->first.end.group, 9);

    const auto events = left.FetchEvents(*request_id);
    REQUIRE_GE(events.size(), 3);
    CHECK_EQ(events[events.size() - 2], "end");
    CHECK_EQ(events.back(), "ok");
}

TEST_CASE("An empty fetch ends without data")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    right.node().AcceptFetch(received->request, FetchOk{});
    right.node().EndFetch(received->request);

    const auto end = left.WaitFetchEnd(*request_id, kWait);
    REQUIRE_MESSAGE(end.has_value(), "left did not see the empty fetch end");
    CHECK_FALSE(*end);
    CHECK(left.WaitFetchOk(*request_id, kWait).has_value());
    CHECK(left.FetchBytes(*request_id).empty());
}

TEST_CASE("A publisher error after fetch data reaches the requester with its code")
{
    for (const bool accept_first : { false, true }) {
        CAPTURE(accept_first);
        const TestIdentity identity;

        Relay left("edge-left", NodeType::kEdge, {}, identity);
        Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

        const auto track = MakeTrack("edge-right", "live");
        right.Publish(track, Bytes("unused"));
        REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

        const auto request_id = left.node().Fetch(track, FetchParams{});
        REQUIRE(request_id.has_value());
        const auto received = right.WaitPeerFetch(kWait);
        REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

        if (accept_first) {
            right.node().AcceptFetch(received->request, FetchOk{});
            REQUIRE_MESSAGE(left.WaitFetchOk(*request_id, kWait).has_value(), "left did not receive FETCH_OK");
        }
        CHECK(right.node().SendFetchData(received->request, SharedBytes("partial")));
        REQUIRE_MESSAGE(left.WaitFetchBytes(*request_id, "partial", kWait), "left did not receive the first bytes");
        right.node().RejectRequest(received->request, RequestError{ 0x10, "gone" });
        CHECK_FALSE(right.node().SendFetchData(received->request, SharedBytes("more")));

        const auto error = left.WaitRequestError(*request_id, kWait);
        REQUIRE_MESSAGE(error.has_value(), "left did not receive the error");
        CHECK_EQ(error->code, 0x10);
        CHECK_EQ(error->reason, "gone");

        // The reset and the error travel on different streams. An end may come first, but the error is last.
        CHECK_EQ(left.FetchEvents(*request_id).back(), "error");
        if (const auto end = left.FetchEnd(*request_id)) {
            CHECK(*end);
        }
    }
}

TEST_CASE("A fetch the publisher resets before any data fails at the requester")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 60000);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    right.node().AcceptFetch(received->request, FetchOk{});
    REQUIRE_MESSAGE(left.WaitFetchOk(*request_id, kWait).has_value(), "left did not receive FETCH_OK");
    right.node().EndFetch(received->request, true);

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the reset did not reach the requester");
    CHECK_EQ(error->code, kRequestInternalError);
}

TEST_CASE("Cancelling a fetch tells the publisher")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    CHECK(right.node().SendFetchData(received->request, SharedBytes("partial")));
    REQUIRE_MESSAGE(left.WaitFetchBytes(*request_id, "partial", kWait), "left did not receive the first bytes");
    left.node().CancelFetch(*request_id);

    REQUIRE_MESSAGE(right.WaitFetchCancel(received->request, kWait), "right did not see the cancel");
    CHECK_FALSE(right.node().SendFetchData(received->request, SharedBytes("more")));
}

TEST_CASE("A fetch without an answer times out and cancels the publisher")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 500);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the fetch did not time out");
    CHECK_EQ(error->code, kRequestTimeout);
    CHECK_MESSAGE(right.WaitFetchCancel(received->request, kWait), "right did not see the cancel");
}

TEST_CASE("Dropping the via mid-fetch ends the fetch at both ends")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity);
    auto via = std::make_unique<Relay>("via-mid",
                                       NodeType::kVia,
                                       std::vector<std::pair<std::string, uint16_t>>{ { "127.0.0.1", left.port() } },
                                       identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via->port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    CHECK(right.node().SendFetchData(received->request, SharedBytes("partial")));
    REQUIRE_MESSAGE(left.WaitFetchBytes(*request_id, "partial", kWait), "left did not receive the first bytes");
    via.reset();

    const auto end = left.WaitFetchEnd(*request_id, kWait);
    REQUIRE_MESSAGE(end.has_value(), "left did not see the fetch end");
    CHECK(*end);
    CHECK_MESSAGE(right.WaitFetchCancel(received->request, kWait), "right did not see the cancel");
}

TEST_CASE("Losing the session after a fetch stream ends does not end the fetch again")
{
    const TestIdentity identity;

    Relay right("edge-right", NodeType::kEdge, {}, identity);
    Relay left("edge-left", NodeType::kEdge, { { "127.0.0.1", right.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    CHECK(right.node().SendFetchData(received->request, SharedBytes("cached")));
    right.node().EndFetch(received->request);
    REQUIRE_MESSAGE(left.WaitFetchEnd(*request_id, kWait).has_value(), "left did not see the fetch stream end");

    const auto restarted = left.Restart("127.0.0.1", right.port());
    REQUIRE_MESSAGE(restarted.ok, restarted.message);

    const auto events = left.FetchEvents(*request_id);
    CHECK_EQ(std::count(events.begin(), events.end(), "end"), 1);
    CHECK(left.FetchEnd(*request_id) == std::optional<bool>{ false });
}

TEST_CASE("An answered fetch whose stream does not start times out")
{
    const TestIdentity identity;

    Relay left("edge-left", NodeType::kEdge, {}, identity, 0, 500);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", left.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    // The answer's callback runs past the deadline and a check sweep. The timeout error still comes after it.
    left.DelayFetchOk(std::chrono::milliseconds(2500));

    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    right.node().AcceptFetch(received->request, FetchOk{});
    REQUIRE_MESSAGE(left.WaitFetchOk(*request_id, kWait).has_value(), "left did not receive FETCH_OK");

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "the fetch without a stream did not time out");
    CHECK_EQ(error->code, kRequestTimeout);
    CHECK_EQ(left.FetchEvents(*request_id), std::vector<std::string>{ "ok", "error" });
}

TEST_CASE("A publisher error waits for a FETCH_OK callback running on another session")
{
    const TestIdentity identity;

    // Left dials the via. Each dialed session has its own network thread. Left's accepted sessions share
    // the listener's thread.
    Relay via("via-mid", NodeType::kVia, {}, identity);
    Relay left("edge-left", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);
    Relay right("edge-right", NodeType::kEdge, { { "127.0.0.1", via.port() } }, identity);

    const auto track = MakeTrack("edge-right", "live");
    right.Publish(track, Bytes("unused"));
    REQUIRE_MESSAGE(left.WaitTrack(track, kWait), "left did not learn the track");

    left.DelayFetchOk(std::chrono::milliseconds(2000));
    const auto request_id = left.node().Fetch(track, FetchParams{});
    REQUIRE(request_id.has_value());
    const auto received = right.WaitPeerFetch(kWait);
    REQUIRE_MESSAGE(received.has_value(), "right did not receive the fetch");

    right.node().AcceptFetch(received->request, FetchOk{});
    REQUIRE_MESSAGE(left.WaitFetchOkStarted(*request_id, kWait), "left did not start OnPeerFetchOk");

    // The direct session is the shorter path. The error reaches left on the listener's thread while the
    // via session's thread is still inside OnPeerFetchOk.
    const auto added = right.Add("127.0.0.1", left.port());
    REQUIRE_MESSAGE(added.ok, added.message);
    REQUIRE_MESSAGE(right.WaitConnectedTo("edge-left", PeerOrigin::kDialed, kWait), "right did not connect to left");
    right.node().RejectRequest(received->request, RequestError{ 0x10, "gone" });

    const auto error = left.WaitRequestError(*request_id, kWait);
    REQUIRE_MESSAGE(error.has_value(), "left did not receive the publisher's error");
    CHECK_EQ(error->code, 0x10);
    REQUIRE_MESSAGE(left.WaitFetchOk(*request_id, kWait).has_value(), "left did not finish OnPeerFetchOk");
    CHECK_EQ(left.FetchEvents(*request_id), std::vector<std::string>{ "ok", "error" });
}
