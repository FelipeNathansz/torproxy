#include <iostream>
#include <vector>
#include <span>
#include <optional>
#include <thread>
#include <cstdint>
#include <cstring>
#include <utility>
#include <cerrno>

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
    uint16_t tor_port = 9050) {
    SocketGuard tor_sock(::socket(AF_INET, SOCK_STREAM, 0));
    if (!tor_sock.is_valid()) return std::nullopt;

    sockaddr_in tor_addr{};
    tor_addr.sin_family = AF_INET;
    tor_addr.sin_port = htons(tor_port);
    ::inet_pton(AF_INET, "127.0.0.1", &tor_addr.sin_addr);

    if (::connect(tor_sock.get(), reinterpret_cast<sockaddr*>(&tor_addr), sizeof(tor_addr)) < 0) {
        return std::nullopt;
    }

    // Handshake SOCKS5
    const uint8_t greeting[3] = {0x05, 0x01, 0x00};
    if (!send_exact(tor_sock, greeting)) return std::nullopt;

    uint8_t greeting_resp[2]{};
    if (!recv_exact(tor_sock, greeting_resp) || greeting_resp[1] != 0x00) return std::nullopt;

    std::vector<uint8_t> req{0x05, 0x01, 0x00, address_type};
    req.insert(req.end(), address, address + address_length);
    const auto* port_bytes = reinterpret_cast<const uint8_t*>(&target_port);
    req.insert(req.end(), port_bytes, port_bytes + sizeof(target_port));
    if (!send_exact(tor_sock, req)) return std::nullopt;

    uint8_t resp[4]{};
    if (!recv_exact(tor_sock, resp) || resp[0] != 0x05 || resp[1] != 0x00) return std::nullopt;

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
            if (!recv_exact(tor_sock, std::span(&domain_length, 1))) return std::nullopt;
            response_address_length = domain_length;
            break;
        }
        default:
            return std::nullopt;
    }

    std::vector<uint8_t> response_address(response_address_length + sizeof(uint16_t));
    if (!recv_exact(tor_sock, response_address)) return std::nullopt;
    return tor_sock;
}

[[nodiscard]] std::optional<SocketGuard> connect_tor_ipv4(const sockaddr_in& target) {
    const auto* address = reinterpret_cast<const uint8_t*>(&target.sin_addr);
    return connect_tor_socks(0x01, address, sizeof(target.sin_addr), target.sin_port);
}

[[nodiscard]] std::optional<SocketGuard> connect_tor_ipv6(const sockaddr_in6& target) {
    const auto* address = reinterpret_cast<const uint8_t*>(&target.sin6_addr);
    return connect_tor_socks(0x04, address, sizeof(target.sin6_addr), target.sin6_port);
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
    char ip_str[INET6_ADDRSTRLEN]{};
    uint16_t target_port = 0;
    std::optional<SocketGuard> tor_sock;

    if (family == AF_INET) {
        auto orig_dst = get_original_destination(client_sock);
        if (!orig_dst) {
            std::cerr << "[Erro] Falha ao obter SO_ORIGINAL_DST. O pacote veio via iptables REDIRECT?\n";
            return;
        }
        ::inet_ntop(AF_INET, &orig_dst->sin_addr, ip_str, sizeof(ip_str));
        target_port = ntohs(orig_dst->sin_port);
        tor_sock = connect_tor_ipv4(*orig_dst);
    } else {
        auto orig_dst = get_original_destination_ipv6(client_sock);
        if (!orig_dst) {
            std::cerr << "[Erro] Falha ao obter IP6T_SO_ORIGINAL_DST. O pacote veio via ip6tables REDIRECT?\n";
            return;
        }
        ::inet_ntop(AF_INET6, &orig_dst->sin6_addr, ip_str, sizeof(ip_str));
        target_port = ntohs(orig_dst->sin6_port);
        tor_sock = connect_tor_ipv6(*orig_dst);
    }

    std::cout << "[Proxy] Redirecionando [" << ip_str << "]:" << target_port << " via Tor\n";
    if (!tor_sock) {
        std::cerr << "[Erro] Falha ao conectar no circuito Tor para " << ip_str << "\n";
        return;
    }

    relay_traffic(std::move(client_sock), std::move(*tor_sock));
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
