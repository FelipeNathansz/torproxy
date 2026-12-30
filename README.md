# 🛡️ Tor Model kernel Proxy (C++20)

Um servidor proxy transparente desenvolvido em **C++20** que intercepta conexões TCP redirecionadas pelo firewall do Linux (`iptables`/Netfilter) e as encapsula de forma segura através da rede **Tor**.

## 🚀 Arquitetura e Funcionamento

1. **Interceptação no Kernel:** Regras de `iptables` ou `ip6tables` (tabela `nat`) capturam o tráfego TCP e o redirecionam localmente para o servidor proxy.
2. **Recuperação de Destino:** O servidor consulta o Netfilter do Linux para extrair o endereço e a porta originais, usando `SO_ORIGINAL_DST` para IPv4 e `IP6T_SO_ORIGINAL_DST` para IPv6.
3. **Túnel SOCKS5:** O proxy negocia um handshake SOCKS5 diretamente com o daemon local do Tor (`127.0.0.1:9050`) e estabelece um túnel bidirecional (*relay*) para destinos IPv4 ou IPv6 utilizando `poll()`.
4. **Listeners locais:** O proxy escuta em `127.0.0.1:9055` e, quando há suporte IPv6 disponível, também em `[::1]:9055`.

## 🔒 Destaques Técnicos e Segurança

* **Sintaxe Moderna (C++20):** Uso de `std::span` para manipulação segura de buffers sem risco de *buffer overflow* e `std::optional` para tratamento explícito de falhas.
* **Gestão de Memória RAII:** Encapsulamento rigoroso de descritores de arquivo (`SocketGuard`) com *Move Semantics*, garantindo o fechamento automático de sockets e prevenindo vazamentos de recursos.
* **Isolamento de Tráfego:** Prevenção contra loops infinitos via filtragem de UID no `iptables` e redirecionamento de consultas DNS (`DNSPort`) para evitar vazamentos de IP.

## 🛠️ Pré-requisitos

* Sistema operacional **Linux** (com suporte a Netfilter/`iptables` e `ip6tables`)
* Compilador com suporte a **C++20** (`g++` 10 ou superior)
* Serviço **Tor** instalado e em execução (`tor`)

## ⚙️ Como Compilar e Executar

```bash
# Compilar o projeto
g++ -std=c++20 -O2 -Wall -Wextra -pthread proxytor.cpp -o proxytor

# Iniciar o servidor proxy
./proxytor
```

## 🔥 Configuração Básica de Firewall (`iptables`)

```bash
TOR_UID=$(id -u debian-tor)

sudo iptables -t nat -A OUTPUT -m owner --uid-owner $TOR_UID -j RETURN
sudo iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN
sudo iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 5353
sudo iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports 9055
```

Para redirecionar conexões TCP IPv6 ao listener local, configure também o `ip6tables`:

```bash
TOR_UID="$(id -u debian-tor)"

sudo ip6tables -t nat -A OUTPUT -m owner --uid-owner "$TOR_UID" -j RETURN
sudo ip6tables -t nat -A OUTPUT -d ::1/128 -j RETURN
sudo ip6tables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports 9055
```
