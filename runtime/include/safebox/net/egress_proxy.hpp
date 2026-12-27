#pragma once

#include "safebox/execution/execution_result.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <vector>

namespace safebox::net {

constexpr const char* kSandboxEgressSocketPath = "/run/safebox/egress.sock";

struct EgressStats {
    std::size_t total_connections{0};
    std::size_t allowed_connections{0};
    std::size_t denied_connections{0};
    std::size_t bytes_tx{0};
    std::size_t bytes_rx{0};
    std::size_t timeout_count{0};
    std::size_t size_limit_exceeded{0};
    std::size_t dns_failures{0};
};

// Host-side trusted HTTP/HTTPS-CONNECT egress proxy reachable ONLY via a
// private AF_UNIX SOCK_STREAM socket bind-mounted into the candidate's rootfs.
//
// Security properties:
// - Candidate remains in an isolated CLONE_NEWNET namespace with loopback DOWN
//   and zero direct AF_INET/AF_INET6 routes or DNS access.
// - Deny-by-default: only explicit hostnames and ports are permitted.
// - DNS resolves strictly inside the trusted host proxy.
// - Every resolved IP is checked against prohibited ranges (loopback, RFC1918,
//   link-local, CGNAT, multicast, unspecified, IPv4-mapped IPv6) unless
//   allow_private_ips=true.
// - Connects directly to the validated sockaddr (no DNS rebinding TOCTOU).
// - Enforces connection limits, connect/request timeouts, and max tx/rx bytes.
// - Does NOT intercept TLS; CONNECT forwards encrypted bytes verbatim and
//   documents hostname/port-level filtering only.
class EgressProxy {
public:
    explicit EgressProxy(execution::EgressPolicy policy);
    ~EgressProxy() noexcept;

    EgressProxy(const EgressProxy&) = delete;
    EgressProxy& operator=(const EgressProxy&) = delete;

    // Creates a 0700 temp dir, binds a 0600 AF_UNIX socket, and starts serving.
    bool start(std::string& error);

    // Stops accepting, joins active handler threads, and cleans up socket/dir.
    void stop() noexcept;

    [[nodiscard]] const std::string& socket_path() const noexcept { return socket_path_; }
    [[nodiscard]] bool running() const noexcept { return running_.load(); }
    [[nodiscard]] EgressStats stats() const;
    [[nodiscard]] std::string audit_jsonl() const;

    // Exposed helper for deterministic unit/adversarial testing.
    static bool is_host_allowed(const execution::EgressPolicy& policy,
                                const std::string& raw_host,
                                std::string& normalized_out);
    static bool is_ip_prohibited(const struct sockaddr* addr, socklen_t len) noexcept;

private:
    void accept_loop();
    void handle_client(int client_fd);
    void log_event(const std::string& decision,
                   const std::string& method,
                   const std::string& host,
                   int port,
                   const std::string& resolved_ip,
                   std::size_t bytes_tx,
                   std::size_t bytes_rx,
                   const std::string& reason);

    execution::EgressPolicy policy_;
    std::string temp_dir_;
    std::string socket_path_;
    int listen_fd_{-1};
    std::atomic<bool> stop_flag_{false};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;

    mutable std::mutex mutex_;
    EgressStats stats_;
    std::string audit_log_;
    std::atomic<std::size_t> active_handlers_{0};
    std::vector<std::thread> handlers_;
};

}  // namespace safebox::net
