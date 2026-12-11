#include <iostream>
#include <vector>
#include <span>
#include <optional>
#include <thread>
#include <cstdint>
#include <cstring>
#include <utility>
#include <iostream>
#include <vector>
#include <span>
#include <optional>
#include <thread>
#include <cstdint>
#include <cstring>
#include <utility>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/netfilter_ipv4.h> // Necessário para SO_ORIGINAL_DST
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

// Conecta ao daemon do Tor (127.0.0.1:9050) usando o IPv4 original interceptado
[[nodiscard]] std::optional<SocketGuard> connect_tor_ipv4(const sockaddr_in& target, uint16_t tor_port = 9050) {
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

    // Requisição SOCKS5 usando IPv4 (ATYP = 0x01) extraído do SO_ORIGINAL_DST
    uint8_t req[10]{};
    req[0] = 0x05; // SOCKS5
    req[1] = 0x01; // CONNECT
    req[2] = 0x00; // RSV
    req[3] = 0x01; // IPv4
    std::memcpy(&req[4], &target.sin_addr.s_addr, 4);
    std::memcpy(&req[8], &target.sin_port, 2);

    if (!send_exact(tor_sock, req)) return std::nullopt;

    uint8_t resp[10]{};
    if (!recv_exact(tor_sock, resp) || resp[1] != 0x00) return std::nullopt;

    return tor_sock;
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

void handle_client(SocketGuard client_sock) {
    auto orig_dst = get_original_destination(client_sock);
    if (!orig_dst) {
        std::cerr << "[Erro] Falha ao obter SO_ORIGINAL_DST. O pacote veio via iptables REDIRECT?\n";
        return;
    }

    char ip_str[INET_ADDRSTRLEN];
    ::inet_ntop(AF_INET, &orig_dst->sin_addr, ip_str, sizeof(ip_str));
    std::cout << "[Proxy] Redirecionando " << ip_str << ":" << ntohs(orig_dst->sin_port) << " via Tor\n";

    auto tor_sock = connect_tor_ipv4(*orig_dst);
    if (!tor_sock) {
        std::cerr << "[Erro] Falha ao conectar no circuito Tor para " << ip_str << "\n";
        return;
    }

    relay_traffic(std::move(client_sock), std::move(*tor_sock));
}

int main() {
    constexpr uint16_t LISTEN_PORT = 9055;

    SocketGuard server_sock(::socket(AF_INET, SOCK_STREAM, 0));
    if (!server_sock.is_valid()) {
        std::cerr << "[Fatal] Erro ao criar socket servidor.\n";
        return 1;
    }

    int opt = 1;
    ::setsockopt(server_sock.get(), SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // Escuta apenas em 127.0.0.1 por segurança
    addr.sin_port = htons(LISTEN_PORT);

    if (::bind(server_sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "[Fatal] Erro no bind da porta " << LISTEN_PORT << "\n";
        return 1;
    }

    if (::listen(server_sock.get(), SOMAXCONN) < 0) {
        std::cerr << "[Fatal] Erro no listen.\n";
        return 1;
    }

    std::cout << "[Ativo] Proxy Transparente Tor escutando em 127.0.0.1:" << LISTEN_PORT << "\n";

    while (true) {
        int client_fd = ::accept(server_sock.get(), nullptr, nullptr);
        if (client_fd >= 0) {
            // Cada conexão é movida com segurança para sua própria thread RAII
            std::thread(handle_client, SocketGuard(client_fd)).detach();
        }
    }

    return 0;
}
