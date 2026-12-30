#include <iostream>
#include <vector>
#include <span>
#include <optional>
#include <thread>
#include <cstdint>
#include <cstring>
#include <utility>
#include <cerrno>
#include <atomic>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <string>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/netfilter_ipv4.h> // Necessário para SO_ORIGINAL_DST
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <unistd.h>
#include <poll.h>

// Classe RAII para gerenciamento seguro de sockets
class SocketGuard {
private:
    int fd_ = -1;

public:
    SocketGuard() = default;
    explicit SocketGuard(int fd) noexcept : fd_(fd) {}
    ~SocketGuard() noexcept { reset(); }

    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;

    SocketGuard(SocketGuard&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    SocketGuard& operator=(SocketGuard&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = new_fd;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool is_valid() const noexcept { return fd_ >= 0; }
};

std::mutex g_event_mutex;
std::atomic<uint64_t> g_next_connection_id{1};

[[nodiscard]] std::string json_escape(const std::string& value) {
    std::string escaped;
    for (unsigned char ch : value) {
        switch (ch) {
            case '"':
                escaped += "\\\"";
                break;
            case '\\':
                escaped += "\\\\";
                break;
            case '\n':
                escaped += "\\n";
                break;
            case '\r':
                escaped += "\\r";
                break;
            case '\t':
                escaped += "\\t";
                break;
            default:
                if (ch < 0x20) {
                    constexpr char hex[] = "0123456789abcdef";
                    escaped += "\\u00";
                    escaped += hex[ch >> 4];
                    escaped += hex[ch & 0x0f];
                } else {
                    escaped += static_cast<char>(ch);
                }
        }
    }
    return escaped;
}

[[nodiscard]] bool emit_event(
    uint64_t connection_id,
    const std::string& event,
    const std::string& details = {}) {
    const char* event_path = std::getenv("TORPROXY_EVENTS");
    if (event_path == nullptr || event_path[0] == '\0') return true;

    std::time_t now = std::time(nullptr);
    std::tm utc{};
    if (::gmtime_r(&now, &utc) == nullptr) return false;
    char timestamp[32]{};
    if (std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc) == 0) return false;

    std::string line = std::string("{\"timestamp\":\"") + timestamp +
        "\",\"event\":\"" + json_escape(event) +
        "\",\"connection_id\":" + std::to_string(connection_id) +
        ",\"proxy_pid\":" + std::to_string(::getpid()) + details + "}\n";

    std::lock_guard<std::mutex> lock(g_event_mutex);
    int fd = ::open(event_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        std::cerr << "[Erro] Não foi possível abrir o arquivo de eventos: " << std::strerror(errno) << "\n";
        return false;
    }

    size_t written = 0;
    while (written < line.size()) {
        ssize_t result = ::write(fd, line.data() + written, line.size() - written);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) {
            std::cerr << "[Erro] Não foi possível gravar evento: " << std::strerror(errno) << "\n";
            ::close(fd);
            return false;
        }
        written += static_cast<size_t>(result);
    }

    if (::close(fd) < 0) {
        std::cerr << "[Erro] Não foi possível fechar arquivo de eventos: " << std::strerror(errno) << "\n";
        return false;
    }
    return true;
}

bool send_exact(const SocketGuard& sock, std::span<const uint8_t> data) noexcept {
    size_t total = 0;
    while (total < data.size()) {
        ssize_t sent = ::send(sock.get(), data.data() + total, data.size() - total, MSG_NOSIGNAL);
        if (sent <= 0) return false;
        total += static_cast<size_t>(sent);
    }
    return true;
}

bool recv_exact(const SocketGuard& sock, std::span<uint8_t> buffer) noexcept {
    size_t total = 0;
    while (total < buffer.size()) {
        ssize_t bytes = ::recv(sock.get(), buffer.data() + total, buffer.size() - total, 0);
        if (bytes <= 0) return false;
        total += static_cast<size_t>(bytes);
    }
    return true;
}

// Consulta o Netfilter do Linux para obter o IP/Porta original antes do redirect do iptables
[[nodiscard]] std::optional<sockaddr_in> get_original_destination(const SocketGuard& client_sock) noexcept {
    sockaddr_in orig_dst{};
    socklen_t len = sizeof(orig_dst);
    if (::getsockopt(client_sock.get(), SOL_IP, SO_ORIGINAL_DST, &orig_dst, &len) < 0) {
        return std::nullopt;
    }
    return orig_dst;
}

[[nodiscard]] std::optional<sockaddr_in6> get_original_destination_ipv6(const SocketGuard& client_sock) noexcept {
    sockaddr_in6 orig_dst{};
    socklen_t len = sizeof(orig_dst);
    if (::getsockopt(client_sock.get(), SOL_IPV6, IP6T_SO_ORIGINAL_DST, &orig_dst, &len) < 0) {
        return std::nullopt;
    }
    return orig_dst;
}

[[nodiscard]] std::optional<SocketGuard> connect_tor_socks(
    uint8_t address_type,
    const uint8_t* address,
    size_t address_length,
    uint16_t target_port,
    std::string& failure_stage,
    uint16_t tor_port = 9050) {
    SocketGuard tor_sock(::socket(AF_INET, SOCK_STREAM, 0));
    if (!tor_sock.is_valid()) {
        failure_stage = "socket_create";
        return std::nullopt;
    }

    sockaddr_in tor_addr{};
    tor_addr.sin_family = AF_INET;
    tor_addr.sin_port = htons(tor_port);
    ::inet_pton(AF_INET, "127.0.0.1", &tor_addr.sin_addr);

    if (::connect(tor_sock.get(), reinterpret_cast<sockaddr*>(&tor_addr), sizeof(tor_addr)) < 0) {
        failure_stage = "socks_connect";
        return std::nullopt;
    }

    sockaddr_in connected_peer{};
    socklen_t peer_length = sizeof(connected_peer);
    if (::getpeername(tor_sock.get(), reinterpret_cast<sockaddr*>(&connected_peer), &peer_length) < 0) {
        failure_stage = "socks_peer_check";
        return std::nullopt;
    }
    if (connected_peer.sin_family != AF_INET ||
        connected_peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        connected_peer.sin_port != htons(tor_port)) {
        failure_stage = "socks_peer_unexpected";
        return std::nullopt;
    }

    // Handshake SOCKS5
    const uint8_t greeting[3] = {0x05, 0x01, 0x00};
    if (!send_exact(tor_sock, greeting)) {
        failure_stage = "greeting_send";
        return std::nullopt;
    }

    uint8_t greeting_resp[2]{};
    if (!recv_exact(tor_sock, greeting_resp)) {
        failure_stage = "greeting_receive";
        return std::nullopt;
    }
    if (greeting_resp[0] != 0x05 || greeting_resp[1] != 0x00) {
        failure_stage = "greeting_rejected";
        return std::nullopt;
    }

    std::vector<uint8_t> req{0x05, 0x01, 0x00, address_type};
    req.insert(req.end(), address, address + address_length);
    uint16_t network_port = ::htons(target_port);
    const auto* port_bytes = reinterpret_cast<const uint8_t*>(&network_port);
    req.insert(req.end(), port_bytes, port_bytes + sizeof(target_port));
    if (!send_exact(tor_sock, req)) {
        failure_stage = "request_send";
        return std::nullopt;
    }

    uint8_t resp[4]{};
    if (!recv_exact(tor_sock, resp)) {
        failure_stage = "reply_receive";
        return std::nullopt;
    }
    if (resp[0] != 0x05 || resp[1] != 0x00) {
        failure_stage = "reply_rejected";
        return std::nullopt;
    }

    size_t response_address_length = 0;
    switch (resp[3]) {
        case 0x01:
            response_address_length = 4;
            break;
        case 0x04:
            response_address_length = 16;
            break;
        case 0x03: {
            uint8_t domain_length = 0;
            if (!recv_exact(tor_sock, std::span(&domain_length, 1))) {
                failure_stage = "reply_domain_length";
                return std::nullopt;
            }
            response_address_length = domain_length;
            break;
        }
        default:
            failure_stage = "reply_address_type";
            return std::nullopt;
    }

    std::vector<uint8_t> response_address(response_address_length + sizeof(uint16_t));
    if (!recv_exact(tor_sock, response_address)) {
        failure_stage = "reply_address_receive";
        return std::nullopt;
    }

    return tor_sock;
}

[[nodiscard]] std::optional<SocketGuard> connect_tor_ipv4(const sockaddr_in& target, std::string& failure_stage) {
    const auto* address = reinterpret_cast<const uint8_t*>(&target.sin_addr);
    return connect_tor_socks(0x01, address, sizeof(target.sin_addr), ::ntohs(target.sin_port), failure_stage);
}

[[nodiscard]] std::optional<SocketGuard> connect_tor_ipv6(const sockaddr_in6& target, std::string& failure_stage) {
    const auto* address = reinterpret_cast<const uint8_t*>(&target.sin6_addr);
    return connect_tor_socks(0x04, address, sizeof(target.sin6_addr), ::ntohs(target.sin6_port), failure_stage);
}

// Faz o túnel bidirecional (Relay) entre o cliente local e o socket do Tor usando poll()
void relay_traffic(SocketGuard client, SocketGuard tor) {
    pollfd fds[2]{};
    fds[0].fd = client.get();
    fds[0].events = POLLIN;
    fds[1].fd = tor.get();
    fds[1].events = POLLIN;

    uint8_t buffer[8192];

    while (true) {
        int ret = ::poll(fds, 2, 30000); // Timeout de 30s de inatividade
        if (ret <= 0) break;

        for (int i = 0; i < 2; ++i) {
            if (fds[i].revents & POLLIN) {
                int src_fd = fds[i].fd;
                const SocketGuard& dst_sock = (i == 0) ? tor : client;

                ssize_t bytes = ::recv(src_fd, buffer, sizeof(buffer), 0);
                if (bytes <= 0) return;

                if (!send_exact(dst_sock, std::span(buffer, static_cast<size_t>(bytes)))) {
                    return;
                }
            } else if (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                return;
            }
        }
    }
}

void handle_client(SocketGuard client_sock, int family) {
    const uint64_t connection_id = g_next_connection_id.fetch_add(1);
    const char* family_name = family == AF_INET ? "ipv4" : "ipv6";
    if (!emit_event(
            connection_id,
            "connection_accepted",
            ",\"family\":\"" + std::string(family_name) + "\"")) {
        std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o evento.\n";
        return;
    }

    char ip_str[INET6_ADDRSTRLEN]{};
    uint16_t target_port = 0;
    std::optional<SocketGuard> tor_sock;

    if (family == AF_INET) {
        auto orig_dst = get_original_destination(client_sock);
        if (!orig_dst) {
            std::cerr << "[Erro] Falha ao obter SO_ORIGINAL_DST. O pacote veio via iptables REDIRECT?\n";
            if (!emit_event(connection_id, "connection_failed", ",\"stage\":\"original_destination\"")) {
                std::cerr << "[Erro] Não foi possível registrar a falha ao obter o destino original.\n";
            }
            return;
        }
        ::inet_ntop(AF_INET, &orig_dst->sin_addr, ip_str, sizeof(ip_str));
        target_port = ntohs(orig_dst->sin_port);
        std::string failure_stage;
        if (!emit_event(
                connection_id,
                "connection_started",
                ",\"family\":\"ipv4\",\"destination_ip\":\"" + json_escape(ip_str) +
                    "\",\"destination_port\":" + std::to_string(target_port))) {
            std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o destino.\n";
            return;
        }
        tor_sock = connect_tor_ipv4(*orig_dst, failure_stage);
        const bool socks_success = tor_sock.has_value();
        const std::string socks_details =
            ",\"socks_ip\":\"127.0.0.1\",\"socks_port\":9050,\"success\":" +
            std::string(socks_success ? "true" : "false") +
            (socks_success ? "" : ",\"failure_stage\":\"" + failure_stage + "\"");
        if (!emit_event(connection_id, "socks_result", socks_details)) {
            std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o resultado SOCKS5.\n";
            return;
        }
    } else {
        auto orig_dst = get_original_destination_ipv6(client_sock);
        if (!orig_dst) {
            std::cerr << "[Erro] Falha ao obter IP6T_SO_ORIGINAL_DST. O pacote veio via ip6tables REDIRECT?\n";
            if (!emit_event(connection_id, "connection_failed", ",\"stage\":\"original_destination\"")) {
                std::cerr << "[Erro] Não foi possível registrar a falha ao obter o destino original.\n";
            }
            return;
        }
        ::inet_ntop(AF_INET6, &orig_dst->sin6_addr, ip_str, sizeof(ip_str));
        target_port = ntohs(orig_dst->sin6_port);
        std::string failure_stage;
        if (!emit_event(
                connection_id,
                "connection_started",
                ",\"family\":\"ipv6\",\"destination_ip\":\"" + json_escape(ip_str) +
                    "\",\"destination_port\":" + std::to_string(target_port))) {
            std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o destino.\n";
            return;
        }
        tor_sock = connect_tor_ipv6(*orig_dst, failure_stage);
        const bool socks_success = tor_sock.has_value();
        const std::string socks_details =
            ",\"socks_ip\":\"127.0.0.1\",\"socks_port\":9050,\"success\":" +
            std::string(socks_success ? "true" : "false") +
            (socks_success ? "" : ",\"failure_stage\":\"" + failure_stage + "\"");
        if (!emit_event(connection_id, "socks_result", socks_details)) {
            std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o resultado SOCKS5.\n";
            return;
        }
    }

    std::cout << "[Proxy] Redirecionando [" << ip_str << "]:" << target_port << " via Tor\n";
    if (!tor_sock) {
        std::cerr << "[Erro] Falha ao conectar no circuito Tor para " << ip_str << "\n";
        return;
    }

    if (!emit_event(connection_id, "relay_started")) {
        std::cerr << "[Erro] Conexão recusada porque não foi possível registrar o início do relay.\n";
        return;
    }
    relay_traffic(std::move(client_sock), std::move(*tor_sock));
    if (!emit_event(connection_id, "relay_finished")) {
        std::cerr << "[Erro] Não foi possível registrar o fim do relay da conexão " << connection_id << ".\n";
    }
}

[[nodiscard]] SocketGuard create_server_socket(int family, uint16_t port) {
    SocketGuard server_sock(::socket(family, SOCK_STREAM, 0));
    if (!server_sock.is_valid()) return {};

    int opt = 1;
    ::setsockopt(server_sock.get(), SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (family == AF_INET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(server_sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return {};
    } else {
        int ipv6_only = 1;
        if (::setsockopt(server_sock.get(), IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only, sizeof(ipv6_only)) < 0) return {};

        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = htons(port);
        if (::bind(server_sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return {};
    }

    if (::listen(server_sock.get(), SOMAXCONN) < 0) return {};
    return server_sock;
}

int main() {
    constexpr uint16_t LISTEN_PORT = 9055;

    SocketGuard ipv4_server = create_server_socket(AF_INET, LISTEN_PORT);
    if (!ipv4_server.is_valid()) {
        std::cerr << "[Fatal] Erro ao iniciar listener IPv4 na porta " << LISTEN_PORT << ".\n";
        return 1;
    }

    SocketGuard ipv6_server = create_server_socket(AF_INET6, LISTEN_PORT);
    if (!ipv6_server.is_valid()) {
        std::cerr << "[Aviso] Listener IPv6 indisponível: " << std::strerror(errno) << "\n";
    }

    std::cout << "[Ativo] Proxy Tor escutando em 127.0.0.1:" << LISTEN_PORT;
    if (ipv6_server.is_valid()) std::cout << " e [::1]:" << LISTEN_PORT;
    std::cout << "\n";

    pollfd listeners[2]{
        {ipv4_server.get(), POLLIN, 0},
        {ipv6_server.get(), POLLIN, 0}
    };

    while (true) {
        int ready = ::poll(listeners, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            std::cerr << "[Fatal] Erro ao aguardar conexões: " << std::strerror(errno) << "\n";
            return 1;
        }

        for (int i = 0; i < 2; ++i) {
            if (!(listeners[i].revents & POLLIN)) continue;
            int client_fd = ::accept(listeners[i].fd, nullptr, nullptr);
            if (client_fd < 0) {
                if (errno != EINTR) std::cerr << "[Erro] Falha ao aceitar conexão: " << std::strerror(errno) << "\n";
                continue;
            }
            int family = i == 0 ? AF_INET : AF_INET6;
            std::thread(handle_client, SocketGuard(client_fd), family).detach();
        }
    }

    return 0;
}
