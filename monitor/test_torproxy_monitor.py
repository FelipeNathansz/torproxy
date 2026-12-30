from io import StringIO
import unittest

from torproxy_monitor import EventMonitor, _read_events


class EventMonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.alerts: list[str] = []
        self.monitor = EventMonitor(1234, self.alerts.append)

    def event(self, event_type: str, **fields: object) -> dict[str, object]:
        return {
            "event": event_type,
            "connection_id": 1,
            "proxy_pid": 1234,
            **fields,
        }

    def accept_and_start(self) -> None:
        self.monitor.process(self.event("connection_accepted", family="ipv6"))
        self.monitor.process(
            self.event(
                "connection_started",
                family="ipv6",
                destination_ip="2001:db8::1",
                destination_port=443,
            )
        )

    def test_valid_socks_flow_reaches_completed_relay(self) -> None:
        self.accept_and_start()
        self.monitor.process(
            self.event("socks_result", socks_ip="127.0.0.1", socks_port=9050, success=True)
        )
        self.monitor.process(self.event("relay_started"))
        self.monitor.process(self.event("relay_finished"))

        self.assertEqual(self.monitor.counts["relay_finished"], 1)
        self.assertEqual(self.monitor.active, {})
        self.assertEqual(self.alerts, [])

    def test_nonlocal_socks_endpoint_is_alerted_and_not_relayed(self) -> None:
        self.accept_and_start()
        self.monitor.process(
            self.event("socks_result", socks_ip="198.51.100.8", socks_port=9050, success=True)
        )

        self.assertEqual(self.monitor.counts["socks_failed"], 1)
        self.assertEqual(self.monitor.active, {})
        self.assertEqual(len(self.alerts), 1)
        self.monitor.process(self.event("relay_started"))
        self.assertEqual(len(self.alerts), 2)

    def test_failed_socks_handshake_is_fail_closed(self) -> None:
        self.accept_and_start()
        self.monitor.process(
            self.event(
                "socks_result",
                socks_ip="127.0.0.1",
                socks_port=9050,
                success=False,
                failure_stage="socks_connect",
            )
        )

        self.assertEqual(self.monitor.counts["socks_failed"], 1)
        self.assertEqual(self.monitor.active, {})
        self.assertIn("handshake SOCKS5 falhou", self.alerts[0])

    def test_event_from_another_process_is_alerted(self) -> None:
        self.monitor.process(
            self.event("connection_accepted", family="ipv4", proxy_pid=4321)
        )

        self.assertEqual(self.monitor.active, {})
        self.assertIn("PID inesperado", self.alerts[0])

    def test_destination_lookup_failure_is_alerted(self) -> None:
        self.monitor.process(self.event("connection_accepted", family="ipv4"))
        self.monitor.process(self.event("connection_failed", stage="original_destination"))

        self.assertEqual(self.monitor.counts["connection_failed"], 1)
        self.assertIn("não conseguiu recuperar o destino", self.alerts[0])

    def test_duplicate_connection_id_is_rejected(self) -> None:
        accepted = self.event("connection_accepted", family="ipv4")
        self.monitor.process(accepted)
        self.monitor.process(accepted)

        self.assertEqual(self.monitor.counts["accepted"], 1)
        self.assertIn(1, self.monitor.active)
        self.assertIn("duplicado", self.alerts[0])

    def test_destination_must_be_text_ip_with_matching_family_and_valid_port(self) -> None:
        invalid_destinations = [
            {"destination_ip": 167772161, "destination_port": 80},
            {"destination_ip": "2001:db8::1", "destination_port": 80, "family": "ipv4"},
            {"destination_ip": "192.0.2.1", "destination_port": True, "family": "ipv4"},
            {"destination_ip": "192.0.2.1", "destination_port": 65536, "family": "ipv4"},
        ]

        for destination in invalid_destinations:
            with self.subTest(destination=destination):
                self.monitor = EventMonitor(1234, self.alerts.append)
                self.monitor.process(self.event("connection_accepted", family="ipv4"))
                self.monitor.process(
                    self.event(
                        "connection_started",
                        family=destination.get("family", "ipv4"),
                        destination_ip=destination["destination_ip"],
                        destination_port=destination["destination_port"],
                    )
                )

                self.assertFalse(self.monitor.active[1]["started"])
                self.assertEqual(self.monitor.counts["started"], 0)
                self.assertIn("destino", self.alerts[-1])

    def test_socks_result_before_destination_is_rejected(self) -> None:
        self.monitor.process(self.event("connection_accepted", family="ipv4"))
        self.monitor.process(
            self.event("socks_result", socks_ip="127.0.0.1", socks_port=9050, success=True)
        )

        self.assertFalse(self.monitor.active[1]["socks_ok"])
        self.assertEqual(self.monitor.counts["socks_ok"], 0)
        self.assertIn("fora de sequência", self.alerts[0])

    def test_non_object_and_invalid_json_lines_are_reported(self) -> None:
        _read_events(StringIO('not-json\n[]\n'), self.monitor)

        self.assertEqual(self.monitor.counts["alerts"], 2)
        self.assertIn("JSON inválida", self.alerts[0])
        self.assertIn("não é um objeto", self.alerts[1])

    def test_report_counts_pending_and_active_relays(self) -> None:
        self.monitor.process(self.event("connection_accepted", family="ipv4"))
        self.monitor.process(
            self.event(
                "connection_started",
                family="ipv4",
                destination_ip="192.0.2.5",
                destination_port=443,
            )
        )
        self.monitor.process(
            self.event("socks_result", socks_ip="127.0.0.1", socks_port=9050, success=True)
        )
        self.monitor.process(self.event("relay_started"))
        self.monitor.process(self.event("connection_accepted", connection_id=2, family="ipv6"))

        report = self.monitor.report()
        self.assertIn("aguardando=1", report)
        self.assertIn("relaying=1", report)


if __name__ == "__main__":
    unittest.main()
