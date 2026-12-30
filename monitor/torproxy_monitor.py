#!/usr/bin/env python3
"""Launch proxytor and continuously validate its structured connection events."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, TextIO


SOCKS_IP = "127.0.0.1"
SOCKS_PORT = 9050
REPORT_INTERVAL_SECONDS = 180
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class EventMonitor:
    def __init__(self, proxy_pid: int, alert: Callable[[str], None] = print) -> None:
        self.proxy_pid = proxy_pid
        self.alert = alert
        self.active: dict[int, dict[str, Any]] = {}
        self.counts = {
            "accepted": 0,
            "started": 0,
            "socks_ok": 0,
            "socks_failed": 0,
            "relay_finished": 0,
            "connection_failed": 0,
            "alerts": 0,
        }

    def _alert(self, message: str) -> None:
        self.counts["alerts"] += 1
        self.alert(f"[ALERTA] {message}")

    def process(self, event: dict[str, Any]) -> None:
        event_type = event.get("event")
        connection_id = event.get("connection_id")
        if type(connection_id) is not int:
            self._alert("evento sem connection_id inteiro")
            return
        if type(event.get("proxy_pid")) is not int or event["proxy_pid"] != self.proxy_pid:
            self._alert(f"PID inesperado no evento da conexão {connection_id}")
            return

        if event_type == "connection_accepted":
            if connection_id in self.active:
                self._alert(f"connection_id duplicado: {connection_id}")
                return
            if event.get("family") not in {"ipv4", "ipv6"}:
                self._alert(f"família IP inválida na conexão {connection_id}")
                return
            self.active[connection_id] = {
                "family": event["family"],
                "started": False,
                "socks_ok": False,
                "relay": False,
            }
            self.counts["accepted"] += 1
            return

        state = self.active.get(connection_id)
        if state is None:
            self._alert(f"evento {event_type!r} sem conexão aceita: {connection_id}")
            return

        if event_type == "connection_started":
            if state["started"]:
                self._alert(f"destino duplicado na conexão {connection_id}")
                return
            destination_ip = event.get("destination_ip")
            if not isinstance(destination_ip, str):
                self._alert(f"destino IP inválido na conexão {connection_id}")
                return
            try:
                destination = ipaddress.ip_address(destination_ip)
            except ValueError:
                self._alert(f"destino IP inválido na conexão {connection_id}")
                return
            expected_version = 4 if event.get("family") == "ipv4" else 6
            port = event.get("destination_port")
            if (
                event.get("family") != state["family"]
                or destination.version != expected_version
                or type(port) is not int
                or not 1 <= port <= 65535
            ):
                self._alert(f"destino inválido na conexão {connection_id}")
                return
            state["started"] = True
            self.counts["started"] += 1
            return

        if event_type == "connection_failed":
            self.active.pop(connection_id)
            self.counts["connection_failed"] += 1
            self._alert(f"proxy não conseguiu recuperar o destino da conexão {connection_id}")
            return

        if event_type == "socks_result":
            if not state["started"] or state["socks_ok"]:
                self._alert(f"resultado SOCKS5 fora de sequência na conexão {connection_id}")
                return
            if (
                event.get("socks_ip") != SOCKS_IP
                or type(event.get("socks_port")) is not int
                or event["socks_port"] != SOCKS_PORT
            ):
                self._alert(f"conexão SOCKS5 fora do destino local permitido: {connection_id}")
                self.active.pop(connection_id)
                self.counts["socks_failed"] += 1
                return
            if event.get("success") is True:
                state["socks_ok"] = True
                self.counts["socks_ok"] += 1
            elif event.get("success") is False:
                self._alert(
                    f"handshake SOCKS5 falhou na conexão {connection_id}: "
                    f"{event.get('failure_stage', 'desconhecido')}"
                )
                self.active.pop(connection_id)
                self.counts["socks_failed"] += 1
            else:
                self._alert(f"resultado SOCKS5 inválido na conexão {connection_id}")
            return

        if event_type == "relay_started":
            if not state["socks_ok"] or state["relay"]:
                self._alert(f"relay sem handshake SOCKS5 válido na conexão {connection_id}")
                return
            state["relay"] = True
            return

        if event_type == "relay_finished":
            if not state["relay"]:
                self._alert(f"fim de relay fora de sequência na conexão {connection_id}")
                return
            self.active.pop(connection_id)
            self.counts["relay_finished"] += 1
            return

        self._alert(f"tipo de evento desconhecido: {event_type!r}")

    def report(self) -> str:
        waiting = sum(not state["socks_ok"] for state in self.active.values())
        relaying = sum(state["relay"] for state in self.active.values())
        return (
            "[RESUMO] "
            f"aceitas={self.counts['accepted']} "
            f"destinos={self.counts['started']} "
            f"SOCKS5_ok={self.counts['socks_ok']} "
            f"SOCKS5_falhas={self.counts['socks_failed']} "
            f"relays_finalizados={self.counts['relay_finished']} "
            f"falhas={self.counts['connection_failed']} "
            f"aguardando={waiting} relaying={relaying} "
            f"alertas={self.counts['alerts']}"
        )


def _read_events(stream: TextIO, monitor: EventMonitor) -> None:
    while True:
        line = stream.readline()
        if not line:
            return
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            monitor._alert(f"linha JSON inválida no log de eventos: {error.msg}")
            continue
        if not isinstance(event, dict):
            monitor._alert("evento JSON não é um objeto")
            continue
        monitor.process(event)


def run(proxy: Path, events_path: Path, interval: int) -> int:
    try:
        events_path.parent.mkdir(parents=False, exist_ok=True)
        fd = os.open(events_path, os.O_CREAT | os.O_APPEND | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
    except OSError as error:
        print(f"[ERRO] Não foi possível abrir o log de eventos: {error}", file=sys.stderr)
        return 1

    event_stream = os.fdopen(fd, "r", encoding="utf-8")
    event_stream.seek(0, os.SEEK_END)
    env = os.environ.copy()
    env["TORPROXY_EVENTS"] = str(events_path.resolve())

    try:
        process = subprocess.Popen([str(proxy.resolve())], env=env)
    except OSError as error:
        event_stream.close()
        print(f"[ERRO] Não foi possível iniciar {proxy}: {error}", file=sys.stderr)
        return 1

    monitor = EventMonitor(process.pid, lambda message: print(message, flush=True))
    print(f"[ATIVO] Monitorando proxy PID {process.pid}; eventos em {events_path}", flush=True)
    next_report = time.monotonic() + interval
    stop_requested = False

    def request_shutdown(signum: int, frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    previous_sigterm = signal.signal(signal.SIGTERM, request_shutdown)
    try:
        while process.poll() is None:
            if stop_requested:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                break
            _read_events(event_stream, monitor)
            if process.poll() is not None:
                break
            now = time.monotonic()
            if now >= next_report:
                print(monitor.report(), flush=True)
                next_report = now + interval
            time.sleep(0.2)
        _read_events(event_stream, monitor)
        print(monitor.report(), flush=True)
        return process.returncode or 0
    except KeyboardInterrupt:
        process.send_signal(signal.SIGTERM)
        try:
            return process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait()
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        event_stream.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Monitora eventos locais do proxy Tor.")
    parser.add_argument(
        "proxy",
        nargs="?",
        type=Path,
        default=PROJECT_ROOT / "proxytor",
        help="caminho do executável proxytor (padrão: executável na raiz do projeto)",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=Path(__file__).with_name("proxytor-events.jsonl"),
        help="arquivo JSONL de eventos (padrão: monitor/proxytor-events.jsonl)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=REPORT_INTERVAL_SECONDS,
        help="intervalo dos relatórios em segundos (padrão: 180)",
    )
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval deve ser maior que zero")
    return run(args.proxy, args.events, args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
