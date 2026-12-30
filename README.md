# 🛡️ Tor Transparent Proxy (C++20)

Um servidor proxy transparente desenvolvido em **C++20** que intercepta conexões TCP redirecionadas pelo firewall do Linux (`iptables`/Netfilter) e as encapsula de forma segura através da rede **Tor**.

## 🚀 Arquitetura e Funcionamento

O desenho do monitor Python está em [`docs/architecture.md`](docs/architecture.md).

1. **Interceptação no Kernel:** Regras de `iptables` ou `ip6tables` (tabela `nat`) capturam o tráfego TCP e o redirecionam localmente para o servidor proxy.
2. **Recuperação de Destino:** O servidor consulta o Netfilter do Linux para extrair o endereço e a porta originais, usando `SO_ORIGINAL_DST` para IPv4 e `IP6T_SO_ORIGINAL_DST` para IPv6.
3. **Túnel SOCKS5:** O proxy negocia um handshake SOCKS5 diretamente com o daemon local do Tor (`127.0.0.1:9050`) e estabelece um túnel bidirecional (*relay*) para destinos IPv4 ou IPv6 utilizando `poll()`.
4. **Listeners locais:** O proxy escuta em `127.0.0.1:9055` e, quando há suporte IPv6 disponível, também em `[::1]:9055`.

### Fluxo simples

```mermaid
flowchart LR
    APP[Aplicação] --> NET[iptables / ip6tables]
    NET -->|Redireciona TCP| PROXY[Proxy C++ :9055]
    PROXY -->|SOCKS5| TOR[Daemon Tor :9050]
    TOR --> EXIT[Destino remoto]
    PROXY -->|Eventos JSONL| MON[Monitor Python]
    MON -->|Alertas e resumo| USER[Operador]
```

## 📊 Avaliação média do projeto

Os valores são uma estimativa técnica da versão atual, em uma escala de 0 a 10. Não representam uma auditoria externa nem uma garantia de anonimato.

| Área | Nota | Motivo |
|---|---:|---|
| Interceptação IPv4 | 9 | Listener e recuperação `SO_ORIGINAL_DST` implementados |
| Interceptação IPv6 | 8 | Listener e recuperação `IP6T_SO_ORIGINAL_DST` implementados |
| Comunicação SOCKS5 | 9 | Handshake local com Tor e fail-closed sem fallback direto |
| Relay TCP | 8 | Encaminhamento bidirecional com `poll()` e RAII |
| Monitoramento Python | 8 | Validação de sequência, alertas e resumos implementados |
| Proteção contra vazamento do host | 3 | Não bloqueia globalmente outros processos de saída |
| Cobertura DNS e UDP | 1 | Não há implementação integrada para DNS/UDP |
| Anonimato observado | 5 | Tor oferece uma camada de anonimato, mas não elimina riscos de vazamento ou identidade da aplicação |

**Média geral atual: 6,4/10.** O cálculo usa a média simples das oito áreas acima.

O projeto já possui uma base funcional de proxy transparente e monitoramento. Para alcançar uma média próxima de 9, precisa adicionar política fail-closed no host, DNS seguro, controle completo IPv4/IPv6, proteção contra vazamento de processos, testes com o Tor real e auditoria independente.

## 🔒 Destaques Técnicos e Segurança

* **Sintaxe Moderna (C++20):** Uso de `std::span` para manipulação segura de buffers sem risco de *buffer overflow* e `std::optional` para tratamento explícito de falhas.
* **Gestão de Memória RAII:** Encapsulamento rigoroso de descritores de arquivo (`SocketGuard`) com *Move Semantics*, garantindo o fechamento automático de sockets e prevenindo vazamentos de recursos.

## 🔒 Eventos e monitoramento

O monitor em `monitor/` inicia o proxy e acompanha seus eventos JSONL: PID, ID da conexão, destino original, resultado da negociação SOCKS5 com `127.0.0.1:9050` e início/fim do relay. O arquivo de eventos é criado com permissões restritas. Falhas e destinos SOCKS inesperados geram alertas imediatos; um resumo é exibido a cada três minutos.

```bash
# Após compilar, iniciar o proxy com monitoramento
python3 monitor/torproxy_monitor.py

# Testes do monitor
python3 -m unittest discover -s monitor -v
```

O intervalo pode ser alterado com `--interval SEGUNDOS`; isso altera a frequência dos resumos, não dos alertas. O monitor pode receber o caminho do executável como argumento. O proxy também pode ser iniciado diretamente com `./proxytor`, mas nesse caso o monitor não será executado.

O proxy não tenta uma conexão direta se o SOCKS5 falhar. O monitor cobre apenas conexões que passam por este proxy: não bloqueia a saída de outros processos do sistema, não substitui regras de firewall fail-closed e não detecta captura passiva. O destino original é gravado em texto no arquivo de eventos. A validação confirma o endereço local do socket e o handshake SOCKS5; SOCKS5 sem autenticação não prova criptograficamente qual processo está escutando nessa porta. Configure `127.0.0.1:9050` para o daemon Tor confiável do host.

## 🛠️ Pré-requisitos

* Sistema operacional **Linux** (com suporte a Netfilter/`iptables` e `ip6tables`)
* Compilador com suporte a **C++20** (`g++` 10 ou superior)
* Serviço **Tor** instalado e em execução (`tor`)
* **Python 3.9 ou superior** para o monitor (sem dependências externas)

## ⚙️ Como Compilar e Executar

```bash
# Compilar o projeto
g++ -std=c++20 -O2 -Wall -Wextra -pthread proxytor.cpp -o proxytor

# Iniciar o proxy com monitoramento
python3 monitor/torproxy_monitor.py
```

## 🔥 Configuração Básica de Firewall (`iptables`)

```bash
TOR_UID=$(id -u debian-tor)

sudo iptables -t nat -A OUTPUT -m owner --uid-owner $TOR_UID -j RETURN
sudo iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN
sudo iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports 9055
```

Para redirecionar conexões TCP IPv6 ao listener local, configure também o `ip6tables`:

```bash
TOR_UID="$(id -u debian-tor)"

sudo ip6tables -t nat -A OUTPUT -m owner --uid-owner "$TOR_UID" -j RETURN
sudo ip6tables -t nat -A OUTPUT -d ::1/128 -j RETURN
sudo ip6tables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports 9055
```

Essas regras são exemplos de redirecionamento, não uma política fail-closed. O projeto não oferece serviço DNS na porta `5353`; não redirecione DNS para essa porta sem configurar outro serviço apropriado.
