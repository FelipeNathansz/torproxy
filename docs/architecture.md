# Arquitetura: monitor do túnel Tor

## Diagrama

```mermaid
flowchart LR
    APP[Aplicações locais] -->|TCP interceptado pelo Netfilter| PROXY[proxytor.cpp]
    PROXY -->|SOCKS5 em loopback| TOR[Daemon Tor]
    TOR -->|Circuito Tor| EXIT[Destino remoto]

    PROXY -->|Eventos JSONL| EVENTS[Arquivo local protegido]
    EVENTS -->|Leitura contínua| MON[monitor/torproxy_monitor.py]
    MON -->|Relatórios e alertas| OUT[Console]
```

## Responsabilidades

- **Proxy C++:** atribui um ID a cada conexão e grava eventos de aceitação, destino original, resultado do SOCKS5, início do relay e encerramento. Se a negociação SOCKS5 falhar, não tenta uma conexão direta.
- **Monitor Python (`monitor/`):** inicia o proxy, lê o arquivo JSONL continuamente, valida sequência dos eventos, PID, endereços e resultado SOCKS5. Exibe alertas imediatos e resumos cumulativos a cada três minutos.
- **Daemon Tor:** estabelece os circuitos através do SOCKS5 local. Esta versão não controla o daemon nem solicita rotação de circuitos.
- **Netfilter:** continua redirecionando as conexões para o proxy conforme a configuração existente.

## Fluxo implementado

1. O monitor cria ou abre o arquivo de eventos com permissões restritas e inicia o executável do proxy com `TORPROXY_EVENTS` configurado.
2. O proxy grava cada evento como uma linha JSON com timestamp UTC, PID e ID da conexão. Destino e falhas são campos estruturados; payloads não são registrados.
3. O monitor valida o evento em relação à sequência da conexão e alerta imediatamente sobre falhas, destinos inesperados ou eventos inválidos.
4. A cada intervalo configurado (três minutos por padrão), o monitor imprime contagens acumuladas e conexões ativas.

## Limites e segurança

- O monitor só observa e controla conexões que passam pelo proxy. Ele não impede que outros processos do host saiam diretamente, não detecta sniffing passivo e não substitui regras de firewall.
- O resumo é cumulativo, não uma janela móvel probabilística. O intervalo de três minutos afeta somente a frequência dos relatórios.
- A validação confirma que a conexão SOCKS aponta para loopback e que o handshake SOCKS5 foi aceito; isso não autentica criptograficamente o processo que atende a porta.
- O destino original é gravado em texto no arquivo de eventos. Proteja o arquivo e limite seu período de retenção conforme a política local.
- Rotação de circuitos, encerramento seletivo de fluxos pelo monitor e integração ao ControlPort não estão implementados nesta versão.

## Validação

- Testes unitários verificam fluxos IPv4/IPv6, sequência de eventos, validação do destino, falhas SOCKS5 e eventos JSON inválidos.
- A compilação C++ verifica a integração do registro de eventos com o proxy.
