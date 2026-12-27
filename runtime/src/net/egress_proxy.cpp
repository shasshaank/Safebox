#include "safebox/net/egress_proxy.hpp"

#include "safebox/execution/test_runner.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace safebox::net {
namespace {

constexpr std::size_t kMaxHeaderBytes = 16 * 1024;
constexpr std::size_t kMaxConcurrentHandlers = 16;

std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_ip_literal_str(const std::string& s) noexcept {
    struct in_addr a4{};
    struct in6_addr a6{};
    return ::inet_pton(AF_INET, s.c_str(), &a4) == 1 ||
           ::inet_pton(AF_INET6, s.c_str(), &a6) == 1;
}

std::string format_sockaddr_ip(const struct sockaddr* addr) {
    char buf[INET6_ADDRSTRLEN]{};
    if (addr->sa_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(addr);
        if (::inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf))) return buf;
    } else if (addr->sa_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        if (::inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf))) return buf;
    }
    return "";
}

bool is_ipv4_prohibited(std::uint32_t host_order_ip) noexcept {
    const std::uint8_t a = static_cast<std::uint8_t>((host_order_ip >> 24) & 0xFF);
    const std::uint8_t b = static_cast<std::uint8_t>((host_order_ip >> 16) & 0xFF);
    const std::uint8_t c = static_cast<std::uint8_t>((host_order_ip >> 8) & 0xFF);
    if (a == 0) return true;                             // 0.0.0.0/8
    if (a == 10) return true;                            // 10.0.0.0/8 RFC1918
    if (a == 100 && b >= 64 && b <= 127) return true;    // 100.64.0.0/10 CGNAT
    if (a == 127) return true;                           // 127.0.0.0/8 loopback
    if (a == 169 && b == 254) return true;               // 169.254.0.0/16 link-local / cloud metadata
    if (a == 172 && b >= 16 && b <= 31) return true;     // 172.16.0.0/12 RFC1918
    if (a == 192 && b == 0 && c == 0) return true;       // 192.0.0.0/24 IETF protocol
    if (a == 192 && b == 0 && c == 2) return true;       // 192.0.2.0/24 TEST-NET-1
    if (a == 192 && b == 168) return true;               // 192.168.0.0/16 RFC1918
    if (a == 198 && (b == 18 || b == 19)) return true;   // 198.18.0.0/15 benchmarking
    if (a >= 224) return true;                           // multicast & reserved
    return false;
}

bool send_all_timeout(int fd, const char* data, std::size_t len, int timeout_ms) {
    std::size_t off = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (off < len) {
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                             deadline - std::chrono::steady_clock::now())
                             .count();
        if (rem <= 0) return false;
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = ::poll(&pfd, 1, static_cast<int>(rem));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        const ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

void send_http_error(int fd, const char* status, const std::string& msg) {
    const std::string body = msg + "\n";
    const std::string resp =
        std::string("HTTP/1.1 ") + status + "\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n\r\n" + body;
    (void)send_all_timeout(fd, resp.data(), resp.size(), 1000);
    // Half-close write end and drain any unread request bytes so closing
    // an AF_UNIX socket does not deliver RST before the client reads the status.
    (void)::shutdown(fd, SHUT_WR);
    char drain[1024];
    for (int i = 0; i < 4; ++i) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 20) <= 0) break;
        const ssize_t n = ::recv(fd, drain, sizeof(drain), MSG_DONTWAIT);
        if (n <= 0) break;
    }
}

bool parse_host_port(const std::string& authority, int default_port,
                     std::string& host_out, int& port_out) {
    host_out.clear();
    port_out = default_port;
    if (authority.empty() || authority.find('@') != std::string::npos ||
        authority.find('/') != std::string::npos || authority.find(' ') != std::string::npos) {
        return false;
    }
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos) return false;
        host_out = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') return false;
            const std::string ps = authority.substr(close + 2);
            if (ps.empty()) return false;
            for (char c : ps) if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            port_out = std::atoi(ps.c_str());
        }
    } else {
        const auto colon = authority.rfind(':');
        if (colon != std::string::npos) {
            host_out = authority.substr(0, colon);
            const std::string ps = authority.substr(colon + 1);
            if (ps.empty()) return false;
            for (char c : ps) if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            port_out = std::atoi(ps.c_str());
        } else {
            host_out = authority;
        }
    }
    return !host_out.empty() && port_out >= 1 && port_out <= 65535;
}

bool connect_validated_addr(const struct addrinfo* ai, int timeout_ms, int& fd_out, int& err_out) {
    fd_out = -1;
    err_out = 0;
    const int fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                            ai->ai_protocol);
    if (fd < 0) {
        err_out = errno;
        return false;
    }
    if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
        fd_out = fd;
        return true;
    }
    if (errno != EINPROGRESS) {
        err_out = errno;
        ::close(fd);
        return false;
    }
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr <= 0) {
        err_out = (pr == 0) ? ETIMEDOUT : errno;
        ::close(fd);
        return false;
    }
    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        err_out = (so_err != 0) ? so_err : errno;
        ::close(fd);
        return false;
    }
    fd_out = fd;
    return true;
}

}  // namespace

EgressProxy::EgressProxy(execution::EgressPolicy policy) : policy_(std::move(policy)) {}

EgressProxy::~EgressProxy() noexcept {
    stop();
}

bool EgressProxy::is_host_allowed(const execution::EgressPolicy& policy,
                                  const std::string& raw_host,
                                  std::string& normalized_out) {
    normalized_out = to_lower(raw_host);
    while (!normalized_out.empty() && normalized_out.back() == '.') {
        normalized_out.pop_back();
    }
    if (normalized_out.empty()) return false;
    if (is_ip_literal_str(normalized_out) && !policy.allow_ip_literals) {
        return false;
    }
    for (const auto& pat_raw : policy.allowed_hosts) {
        std::string pat = to_lower(pat_raw);
        while (!pat.empty() && pat.back() == '.') pat.pop_back();
        if (pat.rfind("*.", 0) == 0) {
            const std::string suffix = pat.substr(1);  // ".example.com"
            if (normalized_out.size() > suffix.size() &&
                normalized_out.compare(normalized_out.size() - suffix.size(),
                                       suffix.size(), suffix) == 0) {
                return true;
            }
        } else if (normalized_out == pat) {
            return true;
        }
    }
    return false;
}

bool EgressProxy::is_ip_prohibited(const struct sockaddr* addr, socklen_t len) noexcept {
    if (!addr) return true;
    if (addr->sa_family == AF_INET && len >= static_cast<socklen_t>(sizeof(struct sockaddr_in))) {
        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(addr);
        return is_ipv4_prohibited(ntohl(s4->sin_addr.s_addr));
    }
    if (addr->sa_family == AF_INET6 && len >= static_cast<socklen_t>(sizeof(struct sockaddr_in6))) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        const auto& b = s6->sin6_addr.s6_addr;
        // Unspecified ::
        bool all_zero = true;
        for (int i = 0; i < 16; ++i) if (b[i] != 0) all_zero = false;
        if (all_zero) return true;
        // Loopback ::1
        bool is_loop = true;
        for (int i = 0; i < 15; ++i) if (b[i] != 0) is_loop = false;
        if (is_loop && b[15] == 1) return true;
        // IPv4-mapped IPv6 ::ffff:a.b.c.d
        bool v4_mapped = true;
        for (int i = 0; i < 10; ++i) if (b[i] != 0) v4_mapped = false;
        if (v4_mapped && b[10] == 0xFF && b[11] == 0xFF) {
            const std::uint32_t v4 =
                (static_cast<std::uint32_t>(b[12]) << 24) |
                (static_cast<std::uint32_t>(b[13]) << 16) |
                (static_cast<std::uint32_t>(b[14]) << 8) |
                static_cast<std::uint32_t>(b[15]);
            return is_ipv4_prohibited(v4);
        }
        // Unique local fc00::/7
        if ((b[0] & 0xFE) == 0xFC) return true;
        // Link-local fe80::/10
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        // Multicast ff00::/8
        if (b[0] == 0xFF) return true;
        return false;
    }
    return true;
}

bool EgressProxy::start(std::string& error) {
    if (running_.load()) return true;
    char tmpl[] = "/tmp/safebox-egress-XXXXXX";
    if (!::mkdtemp(tmpl)) {
        error = std::string("mkdtemp egress dir failed: ") + std::strerror(errno);
        return false;
    }
    temp_dir_ = tmpl;
    (void)::chmod(temp_dir_.c_str(), 0700);
    socket_path_ = temp_dir_ + "/egress.sock";

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = std::string("socket(AF_UNIX) failed: ") + std::strerror(errno);
        stop();
        return false;
    }

    struct sockaddr_un sun{};
    sun.sun_family = AF_UNIX;
    if (socket_path_.size() >= sizeof(sun.sun_path)) {
        ::close(fd);
        error = "egress socket path exceeds sun_path limit";
        stop();
        return false;
    }
    std::memcpy(sun.sun_path, socket_path_.c_str(), socket_path_.size() + 1);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sun), sizeof(sun)) != 0) {
        error = std::string("bind(egress.sock) failed: ") + std::strerror(errno);
        ::close(fd);
        stop();
        return false;
    }
    (void)::chmod(socket_path_.c_str(), 0600);
    if (::listen(fd, 16) != 0) {
        error = std::string("listen(egress.sock) failed: ") + std::strerror(errno);
        ::close(fd);
        stop();
        return false;
    }
    listen_fd_ = fd;
    stop_flag_.store(false);
    running_.store(true);
    accept_thread_ = std::thread(&EgressProxy::accept_loop, this);
    return true;
}

void EgressProxy::stop() noexcept {
    stop_flag_.store(true);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& t : handlers_) {
            if (t.joinable()) t.join();
        }
        handlers_.clear();
    }
    running_.store(false);
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        socket_path_.clear();
    }
    if (!temp_dir_.empty()) {
        ::rmdir(temp_dir_.c_str());
        temp_dir_.clear();
    }
}

EgressStats EgressProxy::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

std::string EgressProxy::audit_jsonl() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return audit_log_;
}

void EgressProxy::log_event(const std::string& decision,
                            const std::string& method,
                            const std::string& host,
                            int port,
                            const std::string& resolved_ip,
                            std::size_t bytes_tx,
                            std::size_t bytes_rx,
                            const std::string& reason) {
    const auto rec = json::Value::make_object({
        {"timestamp", json::Value::make_string(execution::utc_timestamp_iso8601())},
        {"decision", json::Value::make_string(decision)},
        {"method", json::Value::make_string(method)},
        {"host", json::Value::make_string(host)},
        {"port", json::Value::make_int(port)},
        {"resolved_ip", json::Value::make_string(resolved_ip)},
        {"bytes_tx", json::Value::make_int(static_cast<std::int64_t>(bytes_tx))},
        {"bytes_rx", json::Value::make_int(static_cast<std::int64_t>(bytes_rx))},
        {"reason", json::Value::make_string(reason)},
    });
    std::lock_guard<std::mutex> lock(mutex_);
    audit_log_ += json::serialize(rec, false) + "\n";
}

void EgressProxy::accept_loop() {
    while (!stop_flag_.load()) {
        struct pollfd pfd{};
        pfd.fd = listen_fd_;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) continue;

        bool too_many = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.total_connections;
            if (stats_.total_connections > policy_.max_connections ||
                active_handlers_.load() >= kMaxConcurrentHandlers) {
                ++stats_.denied_connections;
                too_many = true;
            }
        }
        if (too_many) {
            send_http_error(cfd, "429 Too Many Requests", "egress connection limit exceeded");
            log_event("deny", "", "", 0, "", 0, 0, "connection limit exceeded");
            ::close(cfd);
            continue;
        }
        active_handlers_.fetch_add(1);
        std::lock_guard<std::mutex> lock(mutex_);
        handlers_.emplace_back(&EgressProxy::handle_client, this, cfd);
    }
}

void EgressProxy::handle_client(int raw_client_fd) {
    struct HandlerGuard {
        std::atomic<std::size_t>& cnt;
        ~HandlerGuard() { cnt.fetch_sub(1); }
    } hguard{active_handlers_};

    UniqueFd client_fd(raw_client_fd);
    const int req_timeout = static_cast<int>(policy_.request_timeout_ms);
    const auto req_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(req_timeout);

    // 1. Read HTTP proxy request header block (bounded).
    std::string req_buf;
    std::size_t header_end = std::string::npos;
    std::array<char, 4096> tmp{};
    while (header_end == std::string::npos) {
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                             req_deadline - std::chrono::steady_clock::now())
                             .count();
        if (rem <= 0) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.timeout_count;
                ++stats_.denied_connections;
            }
            log_event("deny", "", "", 0, "", 0, 0, "request header timeout");
            return;
        }
        struct pollfd pfd{};
        pfd.fd = client_fd.get();
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, static_cast<int>(rem));
        if (pr <= 0) continue;
        const ssize_t n = ::recv(client_fd.get(), tmp.data(), tmp.size(), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return;
        }
        if (n == 0) return;
        req_buf.append(tmp.data(), static_cast<std::size_t>(n));
        if (req_buf.size() > kMaxHeaderBytes) {
            send_http_error(client_fd.get(), "431 Request Header Fields Too Large",
                            "proxy request headers exceed limit");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
                ++stats_.size_limit_exceeded;
            }
            log_event("deny", "", "", 0, "", req_buf.size(), 0, "header size limit exceeded");
            return;
        }
        header_end = req_buf.find("\r\n\r\n");
    }

    const std::string header_block = req_buf.substr(0, header_end);
    const std::string leftover = req_buf.substr(header_end + 4);

    const auto first_crlf = header_block.find("\r\n");
    const std::string req_line = (first_crlf == std::string::npos)
        ? header_block : header_block.substr(0, first_crlf);
    const auto sp1 = req_line.find(' ');
    const auto sp2 = (sp1 == std::string::npos) ? std::string::npos : req_line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
        send_http_error(client_fd.get(), "400 Bad Request", "malformed proxy request line");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", "", "", 0, "", 0, 0, "malformed request line");
        return;
    }

    const std::string method = req_line.substr(0, sp1);
    const std::string target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    const std::string version = req_line.substr(sp2 + 1);
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        send_http_error(client_fd.get(), "400 Bad Request", "unsupported HTTP version");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", method, "", 0, "", 0, 0, "unsupported HTTP version");
        return;
    }

    std::string raw_host;
    int port = 443;
    std::string origin_path;
    const bool is_connect = (method == "CONNECT");
    if (is_connect) {
        if (!parse_host_port(target, 443, raw_host, port)) {
            send_http_error(client_fd.get(), "400 Bad Request", "invalid CONNECT target");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
            }
            log_event("deny", method, target, 0, "", 0, 0, "invalid CONNECT target");
            return;
        }
    } else if (target.rfind("http://", 0) == 0) {
        const std::string rest = target.substr(7);
        const auto slash = rest.find('/');
        const std::string authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
        origin_path = (slash == std::string::npos) ? "/" : rest.substr(slash);
        if (!parse_host_port(authority, 80, raw_host, port)) {
            send_http_error(client_fd.get(), "400 Bad Request", "invalid HTTP proxy URI");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
            }
            log_event("deny", method, authority, 0, "", 0, 0, "invalid HTTP proxy URI");
            return;
        }
    } else {
        send_http_error(client_fd.get(), "400 Bad Request",
                        "only CONNECT and absolute-URI http:// proxy requests are allowed");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", method, target, 0, "", 0, 0, "disallowed proxy request form");
        return;
    }

    // Reject Host header mismatch and smuggling headers on non-CONNECT requests.
    std::string filtered_headers;
    if (first_crlf != std::string::npos) {
        std::size_t pos = first_crlf + 2;
        bool has_cl = false;
        bool has_te = false;
        while (pos < header_block.size()) {
            const auto eol = header_block.find("\r\n", pos);
            const std::string line = (eol == std::string::npos)
                ? header_block.substr(pos) : header_block.substr(pos, eol - pos);
            pos = (eol == std::string::npos) ? header_block.size() : eol + 2;
            const auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            const std::string hname = to_lower(line.substr(0, colon));
            std::string hval = line.substr(colon + 1);
            while (!hval.empty() && (hval.front() == ' ' || hval.front() == '\t')) hval.erase(hval.begin());
            if (hname == "host") {
                std::string hh;
                int hp = port;
                if (parse_host_port(hval, port, hh, hp) && to_lower(hh) != to_lower(raw_host)) {
                    send_http_error(client_fd.get(), "400 Bad Request", "Host header mismatch");
                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        ++stats_.denied_connections;
                    }
                    log_event("deny", method, raw_host, port, "", 0, 0, "Host header mismatch");
                    return;
                }
            }
            if (hname == "content-length") has_cl = true;
            if (hname == "transfer-encoding") has_te = true;
            if (hname.rfind("proxy-", 0) == 0 || hname == "connection") continue;
            filtered_headers += line + "\r\n";
        }
        if (has_cl && has_te) {
            send_http_error(client_fd.get(), "400 Bad Request",
                            "ambiguous Content-Length and Transfer-Encoding");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
            }
            log_event("deny", method, raw_host, port, "", 0, 0, "HTTP smuggling header rejected");
            return;
        }
    }

    // 2. Enforce hostname & port allowlists (deny-by-default).
    std::string norm_host;
    if (!is_host_allowed(policy_, raw_host, norm_host)) {
        send_http_error(client_fd.get(), "403 Forbidden",
                        "destination host not permitted by SafeBox egress policy");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", method, raw_host, port, "", 0, 0, "host not in allowlist");
        return;
    }
    if (std::find(policy_.allowed_ports.begin(), policy_.allowed_ports.end(), port) ==
        policy_.allowed_ports.end()) {
        send_http_error(client_fd.get(), "403 Forbidden",
                        "destination port not permitted by SafeBox egress policy");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", method, norm_host, port, "", 0, 0, "port not in allowlist");
        return;
    }

    // 3. Resolve DNS strictly on the trusted host proxy and validate ALL IPs.
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    const std::string port_str = std::to_string(port);
    struct addrinfo* res_ai = nullptr;
    const int grc = ::getaddrinfo(norm_host.c_str(), port_str.c_str(), &hints, &res_ai);
    if (grc != 0 || !res_ai) {
        send_http_error(client_fd.get(), "502 Bad Gateway", "DNS resolution failed");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
            ++stats_.dns_failures;
        }
        log_event("deny", method, norm_host, port, "", 0, 0, "DNS resolution failed");
        return;
    }

    struct AddrInfoGuard {
        struct addrinfo* p;
        ~AddrInfoGuard() { if (p) ::freeaddrinfo(p); }
    } ai_guard{res_ai};

    const struct addrinfo* chosen = nullptr;
    std::string resolved_ip;
    for (const struct addrinfo* ai = res_ai; ai; ai = ai->ai_next) {
        if (!policy_.allow_private_ips && is_ip_prohibited(ai->ai_addr, ai->ai_addrlen)) {
            send_http_error(client_fd.get(), "403 Forbidden",
                            "resolved IP belongs to prohibited internal/private range");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
            }
            log_event("deny", method, norm_host, port, format_sockaddr_ip(ai->ai_addr),
                      0, 0, "prohibited IP range (rebinding/SSRF defense)");
            return;
        }
        if (!chosen) {
            chosen = ai;
            resolved_ip = format_sockaddr_ip(ai->ai_addr);
        }
    }
    if (!chosen) {
        send_http_error(client_fd.get(), "502 Bad Gateway", "no valid destination address");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
        }
        log_event("deny", method, norm_host, port, "", 0, 0, "no valid destination address");
        return;
    }

    // 4. Connect directly to the validated sockaddr (no second DNS lookup!).
    int raw_upstream = -1;
    int conn_err = 0;
    if (!connect_validated_addr(chosen, static_cast<int>(policy_.connect_timeout_ms),
                                raw_upstream, conn_err)) {
        const bool is_to = (conn_err == ETIMEDOUT);
        send_http_error(client_fd.get(), is_to ? "504 Gateway Timeout" : "502 Bad Gateway",
                        is_to ? "upstream connect timed out" : "upstream connect failed");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.denied_connections;
            if (is_to) ++stats_.timeout_count;
        }
        log_event("deny", method, norm_host, port, resolved_ip, 0, 0,
                  is_to ? "connect timeout" : "connect failed");
        return;
    }
    UniqueFd upstream_fd(raw_upstream);

    std::size_t tx = 0;
    std::size_t rx = 0;
    std::string reason = "completed";

    if (is_connect) {
        const std::string ok_resp = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (!send_all_timeout(client_fd.get(), ok_resp.data(), ok_resp.size(), req_timeout)) {
            return;
        }
        if (!leftover.empty()) {
            if (leftover.size() > policy_.max_request_bytes ||
                !send_all_timeout(upstream_fd.get(), leftover.data(), leftover.size(), req_timeout)) {
                return;
            }
            tx += leftover.size();
        }
    } else {
        const std::string out_req =
            method + " " + origin_path + " HTTP/1.1\r\n" +
            filtered_headers + "Connection: close\r\n\r\n";
        if (out_req.size() + leftover.size() > policy_.max_request_bytes) {
            send_http_error(client_fd.get(), "413 Payload Too Large", "request exceeds max_request_bytes");
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.denied_connections;
                ++stats_.size_limit_exceeded;
            }
            log_event("deny", method, norm_host, port, resolved_ip,
                      out_req.size() + leftover.size(), 0, "request size limit exceeded");
            return;
        }
        if (!send_all_timeout(upstream_fd.get(), out_req.data(), out_req.size(), req_timeout) ||
            (!leftover.empty() &&
             !send_all_timeout(upstream_fd.get(), leftover.data(), leftover.size(), req_timeout))) {
            return;
        }
        tx += out_req.size() + leftover.size();
    }

    // 5. Bidirectional relay enforcing request timeout and max tx/rx byte limits.
    bool client_open = true;
    bool upstream_open = true;
    std::array<char, 8192> buf{};
    while (!stop_flag_.load() && (client_open || upstream_open)) {
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                             req_deadline - std::chrono::steady_clock::now())
                             .count();
        if (rem <= 0) {
            reason = "relay timeout";
            std::lock_guard<std::mutex> lock(mutex_);
            ++stats_.timeout_count;
            break;
        }
        struct pollfd pfds[2]{};
        int nfds = 0;
        if (client_open) {
            pfds[nfds].fd = client_fd.get();
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (upstream_open) {
            pfds[nfds].fd = upstream_fd.get();
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        const int pr = ::poll(pfds, static_cast<nfds_t>(nfds),
                              static_cast<int>(std::min<std::int64_t>(rem, 100)));
        if (pr <= 0) continue;

        int idx = 0;
        if (client_open) {
            if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                const ssize_t n = ::recv(client_fd.get(), buf.data(), buf.size(), 0);
                if (n > 0) {
                    if (tx + static_cast<std::size_t>(n) > policy_.max_request_bytes) {
                        reason = "max_request_bytes exceeded";
                        std::lock_guard<std::mutex> lock(mutex_);
                        ++stats_.size_limit_exceeded;
                        break;
                    }
                    if (!send_all_timeout(upstream_fd.get(), buf.data(),
                                          static_cast<std::size_t>(n),
                                          static_cast<int>(rem))) {
                        break;
                    }
                    tx += static_cast<std::size_t>(n);
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    client_open = false;
                    ::shutdown(upstream_fd.get(), SHUT_WR);
                }
            }
            ++idx;
        }
        if (upstream_open) {
            if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                const ssize_t n = ::recv(upstream_fd.get(), buf.data(), buf.size(), 0);
                if (n > 0) {
                    if (rx + static_cast<std::size_t>(n) > policy_.max_response_bytes) {
                        reason = "max_response_bytes exceeded";
                        std::lock_guard<std::mutex> lock(mutex_);
                        ++stats_.size_limit_exceeded;
                        break;
                    }
                    if (!send_all_timeout(client_fd.get(), buf.data(),
                                          static_cast<std::size_t>(n),
                                          static_cast<int>(rem))) {
                        break;
                    }
                    rx += static_cast<std::size_t>(n);
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    upstream_open = false;
                    ::shutdown(client_fd.get(), SHUT_WR);
                    // Once upstream has closed the response, do not wait in a
                    // half-close deadlock for the client to close its write end.
                    if (!is_connect) {
                        client_open = false;
                    }
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.allowed_connections;
        stats_.bytes_tx += tx;
        stats_.bytes_rx += rx;
    }
    log_event("allow", method, norm_host, port, resolved_ip, tx, rx, reason);
}

}  // namespace safebox::net
