// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

// Run twice to send data both ways over node channels. The run given --remote or --remote-id opens
// a channel to the other run and writes a line on it each interval. Every run opens a channel back
// to any node that opens one to it. A node channel carries data one way, so each direction is its
// own channel.

#include "example_util.h"

#include <chrono>
#include <condition_variable>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <thread>

namespace {

    /// First line on every channel. kAppData leaves the application to say what the bytes are.
    constexpr std::string_view kGreeting = "moq-fabric-peer/1";

    class PeerApp : public moq::fabric::Delegate
    {
      public:
        PeerApp(std::shared_ptr<spdlog::logger> logger, const moq::fabric::examples::ExampleOptions& options)
          : logger_(std::move(logger))
          , remote_(options.remote)
          , remote_id_(options.remote_id)
          , payload_(options.payload)
          , interval_(options.interval_ms)
          , ttl_ms_(options.ttl_ms)
        {
        }

        ~PeerApp() { Stop(); }

        void Attach(moq::fabric::PeerManager& peers) { peers_ = &peers; }

        void Start()
        {
            worker_ = std::thread([this] { Run(); });
        }

        /// Joins the send thread, then finishes every channel this run opened so the other run sees
        /// a clean close. Call it while the PeerManager is still alive.
        void Stop()
        {
            {
                std::lock_guard lock(mu_);
                if (stop_) {
                    return;
                }
                stop_ = true;
            }
            cv_.notify_all();
            if (worker_.joinable()) {
                worker_.join();
            }

            std::map<std::uint64_t, Outbound> closing;
            {
                std::lock_guard lock(mu_);
                closing.swap(outbound_);
                outbound_by_node_.clear();
            }
            for (const auto& [channel_id, channel] : closing) {
                if (peers_ != nullptr && peers_->CloseNodeChannel(channel_id) == moq::fabric::NodeChannelStatus::kOk) {
                    logger_->info("finished channel {} to {}", channel_id, channel.name);
                }
            }
        }

        void OnPeerUp(std::uint64_t session_id) override { logger_->info("peer up session {}", session_id); }

        void OnPeerDown(std::uint64_t session_id) override { logger_->info("peer down session {}", session_id); }

        void OnPeerChannelData(std::uint64_t source_node_id,
                               std::uint64_t channel_id,
                               moq::fabric::DataType type,
                               bool is_new_channel,
                               std::shared_ptr<const std::vector<uint8_t>> data) override
        {
            std::vector<std::string> lines;
            std::string name;
            bool bad_greeting = false;
            {
                std::lock_guard lock(mu_);
                if (stop_) {
                    return;
                }
                name = NameOf(source_node_id);
                auto& channel = inbound_[channel_id];
                if (is_new_channel) {
                    channel.node_id = source_node_id;
                    reply_to_.insert(source_node_id);
                }
                if (data) {
                    channel.buffer.append(data->begin(), data->end());
                }

                // The channel is a byte stream. Writes can arrive split or joined, so split on newlines.
                for (auto end = channel.buffer.find('\n'); end != std::string::npos; end = channel.buffer.find('\n')) {
                    auto line = channel.buffer.substr(0, end);
                    channel.buffer.erase(0, end + 1);
                    if (!channel.greeted) {
                        channel.greeted = true;
                        bad_greeting = line != kGreeting;
                        continue;
                    }
                    lines.push_back(std::move(line));
                }
            }

            if (is_new_channel) {
                logger_->info("channel {} opened by {}{}",
                              channel_id,
                              name,
                              type == moq::fabric::DataType::kAppData ? "" : " with an unexpected data type");
            }
            if (bad_greeting) {
                logger_->warn("channel {} from {} is not a moq-fabric-peer channel, closing it", channel_id, name);
                if (const auto status = peers_->CloseNodeChannel(channel_id);
                    status != moq::fabric::NodeChannelStatus::kOk) {
                    logger_->warn("closing channel {} failed with status {}", channel_id, static_cast<int>(status));
                }
                return;
            }
            for (const auto& line : lines) {
                logger_->info("received \"{}\" on channel {} from {}", line, channel_id, name);
            }
        }

        void OnPeerChannelClosed(std::uint64_t node_id, std::uint64_t channel_id, bool reset) override
        {
            std::string name;
            bool outbound = false;
            {
                std::lock_guard lock(mu_);
                name = NameOf(node_id);
                if (const auto it = outbound_.find(channel_id); it != outbound_.end()) {
                    outbound = true;
                    outbound_by_node_.erase(it->second.node_id);
                    outbound_.erase(it);
                } else if (inbound_.erase(channel_id) > 0) {
                    reply_to_.erase(node_id);
                } else {
                    return;
                }
            }
            if (outbound) {
                // A stop from the receiver, a TTL miss, or a lost path. The send loop opens a new
                // channel once the node is reachable again.
                logger_->info("channel {} to {} was reset", channel_id, name);
            } else {
                logger_->info("channel {} from {} {}", channel_id, name, reset ? "was reset" : "finished");
            }
        }

      private:
        struct Outbound
        {
            std::uint64_t node_id{ 0 };
            std::string name;
        };

        struct Inbound
        {
            std::uint64_t node_id{ 0 };
            std::string buffer;
            bool greeted{ false };
        };

        /// Caller holds mu_.
        std::string NameOf(std::uint64_t node_id) const
        {
            if (const auto it = names_.find(node_id); it != names_.end()) {
                return it->second;
            }
            return moq::fabric::FormatNodeId(node_id);
        }

        /// Nodes this run should have a channel to: the --remote direct peer, the --remote-id node,
        /// and every node that opened a channel to this run. Also remembers the contact label of
        /// each direct peer for log lines. A node reached only through relays keeps its numeric name.
        /// Runs on the send thread. The receive callbacks only read the names.
        std::map<std::uint64_t, std::string> Targets()
        {
            std::map<std::uint64_t, std::string> labels;
            std::map<std::uint64_t, std::string> targets;
            for (const auto& peer : peers_->Peers()) {
                if (!peer.identified) {
                    continue;
                }
                labels[peer.node_id] = peer.contact;
                if (!remote_.empty() && peer.status == moq::fabric::PeerLinkStatus::kConnected &&
                    peer.contact == remote_) {
                    targets.emplace(peer.node_id, peer.contact);
                }
            }

            std::lock_guard lock(mu_);
            for (const auto& [node_id, label] : labels) {
                names_[node_id] = label;
            }
            if (remote_id_ != 0) {
                targets.emplace(remote_id_, NameOf(remote_id_));
            }
            for (const auto node_id : reply_to_) {
                targets.emplace(node_id, NameOf(node_id));
            }
            std::erase_if(targets, [&](const auto& target) { return outbound_by_node_.contains(target.first); });
            return targets;
        }

        void OpenChannels()
        {
            for (const auto& [node_id, name] : Targets()) {
                const auto opened =
                  peers_->CreateNodeChannel(node_id, moq::fabric::DataType::kAppData, /*priority=*/5, ttl_ms_);
                if (opened.status == moq::fabric::NodeChannelStatus::kErrorNoRoute) {
                    // Not reachable yet. Try again next interval.
                    continue;
                }
                if (opened.status != moq::fabric::NodeChannelStatus::kOk) {
                    logger_->warn("cannot open a channel to {}: status {}", name, static_cast<int>(opened.status));
                    continue;
                }

                // A short TTL or a lost path can close the channel before it is recorded below, and
                // OnPeerChannelClosed ignores an id it does not know. Then the greeting is not found.
                const std::string greeting = std::string(kGreeting) + "\n";
                if (peers_->SendToNodeChannel(
                      opened.channel_id,
                      std::make_shared<const std::vector<uint8_t>>(greeting.begin(), greeting.end())) ==
                    moq::fabric::NodeChannelStatus::kErrorNotFound) {
                    logger_->info(
                      "channel {} to {} closed while opening, retrying next interval", opened.channel_id, name);
                    continue;
                }
                {
                    std::lock_guard lock(mu_);
                    outbound_[opened.channel_id] = Outbound{ node_id, name };
                    outbound_by_node_[node_id] = opened.channel_id;
                }
                logger_->info("opened channel {} to {}", opened.channel_id, name);
            }
        }

        void SendLine()
        {
            std::map<std::uint64_t, Outbound> channels;
            std::string line;
            {
                std::lock_guard lock(mu_);
                if (outbound_.empty()) {
                    return;
                }
                channels = outbound_;
                line = payload_ + " " + std::to_string(++sequence_);
            }

            const std::string bytes = line + "\n";
            const auto data = std::make_shared<const std::vector<uint8_t>>(bytes.begin(), bytes.end());
            std::vector<std::uint64_t> gone;
            for (const auto& [channel_id, channel] : channels) {
                const auto status = peers_->SendToNodeChannel(channel_id, data);
                if (status == moq::fabric::NodeChannelStatus::kOk) {
                    logger_->info("sent \"{}\" on channel {} to {}", line, channel_id, channel.name);
                } else if (status == moq::fabric::NodeChannelStatus::kErrorNotFound) {
                    gone.push_back(channel_id);
                }
            }

            // Closed without a callback reaching this run, for example while it was opening.
            // Forgetting it lets the next interval open a new channel to that node.
            std::lock_guard lock(mu_);
            for (const auto channel_id : gone) {
                if (const auto it = outbound_.find(channel_id); it != outbound_.end()) {
                    logger_->info("channel {} to {} is gone, reopening", channel_id, it->second.name);
                    if (const auto by_node = outbound_by_node_.find(it->second.node_id);
                        by_node != outbound_by_node_.end() && by_node->second == channel_id) {
                        outbound_by_node_.erase(by_node);
                    }
                    outbound_.erase(it);
                }
            }
        }

        void Run()
        {
            while (true) {
                OpenChannels();
                SendLine();

                std::unique_lock lock(mu_);
                if (cv_.wait_for(lock, interval_, [&] { return stop_; })) {
                    return;
                }
            }
        }

        std::shared_ptr<spdlog::logger> logger_;
        const std::string remote_;
        const std::uint64_t remote_id_;
        const std::string payload_;
        const std::chrono::milliseconds interval_;
        const std::uint32_t ttl_ms_;
        moq::fabric::PeerManager* peers_{ nullptr };

        std::mutex mu_;
        std::condition_variable cv_;
        bool stop_{ false };
        std::uint64_t sequence_{ 0 };
        std::map<std::uint64_t, Outbound> outbound_;
        std::map<std::uint64_t, std::uint64_t> outbound_by_node_;
        std::map<std::uint64_t, Inbound> inbound_;
        std::set<std::uint64_t> reply_to_;
        std::map<std::uint64_t, std::string> names_;
        std::thread worker_;
    };

} // namespace

int
main(int argc, char** argv)
{
    using moq::fabric::examples::ExampleKind;

    try {
        const auto options = moq::fabric::examples::ParseArgs(ExampleKind::kPeer, argc, argv);
        if (options.common.help) {
            std::cout << moq::fabric::examples::HelpText(ExampleKind::kPeer);
            return 0;
        }

        moq::fabric::examples::CheckCertificate(options.common.cert, options.common.key);
        auto logger = moq::fabric::examples::MakeLogger(options.common.node_id);
        PeerApp app(logger, options);

        // Declared after the manager so Stop() finishes the channels while the manager is still alive.
        moq::fabric::PeerManager peers(moq::fabric::examples::MakeConfig(options.common, logger));
        struct StopChannels
        {
            PeerApp& app;
            ~StopChannels() { app.Stop(); }
        } stop_channels{ app };

        app.Attach(peers);
        peers.SetDelegate(&app);
        app.Start();
        logger->info("peer {} node id {} listening on {}",
                     options.common.node_id,
                     moq::fabric::FormatNodeId(peers.LocalNodeId()),
                     options.common.listen_port);

        moq::fabric::examples::WaitForInterrupt();
        logger->info("stopping");
        app.Stop();
        // The finish is queued on the packet thread. Give it a moment to leave before the sessions close.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        peers.SetDelegate(nullptr);
        spdlog::drop(logger->name());
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        std::cerr << moq::fabric::examples::HelpText(ExampleKind::kPeer);
        return 1;
    }
    return 0;
}
