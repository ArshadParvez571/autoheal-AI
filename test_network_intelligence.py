"""Mock-only network diagnosis and monitoring coverage."""
import unittest
from unittest.mock import patch

from diagnosis.network_diagnosis import diagnose_network
from healing import network_repair
from monitoring import network_monitor


def sampled_network(*, internet=True, dns=True, loss=0, latency=24, status="Up", gateway=True):
    adapters = [{"name": "Wi-Fi", "status": status, "physical": True,
                 "ipv4_addresses": ["192.0.2.10"], "ipv4_gateways": ["192.0.2.1"]}]
    return {
        "internet_reachable": internet, "dns_working": dns,
        "packet_loss_pct": loss, "latency_ms": latency,
        "active_adapters": ([{"name": "Wi-Fi", "physical": True, "virtual": False}]
                             if status == "Up" else []),
        "adapter_states": adapters, "gateway_reachable": gateway,
        "target_adapter": {"name": "Wi-Fi", "status": status,
                           "unique": True, "active": status == "Up",
                           "physical": True, "internet_reachable": internet,
                           "packet_loss_pct": loss},
        "independent_connection_available": True,
    }


class NetworkDiagnosisTests(unittest.TestCase):
    def test_dns_failure_is_distinguished_from_internet_outage(self):
        result = diagnose_network(sampled_network(dns=False))
        self.assertIn("DNS resolution failure", [item["status"] for item in result["diagnoses"]])
        self.assertNotIn("Internet reachability failure", [item["status"] for item in result["diagnoses"]])

    def test_internet_outage_with_gateway_failure_is_caveated(self):
        result = diagnose_network(sampled_network(internet=False, dns=False, gateway=False))
        explanation = " ".join(item["explanation"] for item in result["diagnoses"])
        self.assertIn("ping", explanation)
        self.assertIn("does not prove", explanation)

    def test_packet_loss_is_not_attributed_to_faulty_adapter(self):
        result = diagnose_network(sampled_network(loss=75))
        diagnosis = next(item for item in result["diagnoses"] if item["status"] == "Packet loss")
        self.assertIn("does not identify a faulty adapter", diagnosis["explanation"])

    def test_disconnected_adapter_is_currently_reported(self):
        result = diagnose_network(sampled_network(internet=False, status="Disconnected"))
        self.assertIn("Local adapter connection unavailable", [item["status"] for item in result["diagnoses"]])

    def test_historical_wifi_events_are_deduplicated_and_not_current_fault_claim(self):
        event = {"source": "Microsoft-Windows-WLAN-AutoConfig", "event_id": 8003,
                 "timestamp": "2026-12-01T10:00:00Z", "severity": "Warning",
                 "message": "Wi-Fi disconnected from Wi-Fi"}
        result = diagnose_network(sampled_network(), [event, dict(event)])
        self.assertEqual(result["wifi_event_count"], 1)
        self.assertEqual(result["wifi_event_history"][0]["occurrences"], 1)
        self.assertIn("Historical event evidence", result["wifi_event_history"][0]["classification"])
        self.assertIn("does not prove", result["wifi_event_history"][0]["adapter_correlation"])


class NetworkProbeTests(unittest.TestCase):
    def _check(self, *, internet, dns, loss=0, status="Up", gateway=None):
        calls = {"count": 0}
        def tcp(*_args, **_kwargs):
            index = calls["count"]
            calls["count"] += 1
            ok = internet and (loss == 0 or index % 3 == 0)
            return (ok, 25 if ok else None)
        detail = {"name": "Wi-Fi", "status": status, "physical": True,
                  "ipv4_addresses": ["192.0.2.10"] if status == "Up" else [],
                  "ipv6_addresses": [], "ipv4_gateways": ["192.0.2.1"] if status == "Up" else []}
        with patch.object(network_monitor, "tcp_probe", side_effect=tcp), \
             patch.object(network_monitor, "dns_probe", return_value=dns), \
             patch.object(network_monitor, "get_active_adapters", return_value=(
                 [{"name": "Wi-Fi", "physical": True, "virtual": False}] if status == "Up" else [])), \
             patch.object(network_monitor, "get_network_adapter_details", return_value={"adapters": [detail], "errors": []}), \
             patch.object(network_monitor, "gateway_probe", return_value=gateway):
            return network_monitor.check_network()

    def test_monitor_distinguishes_internet_outage_dns_failure_and_packet_loss(self):
        outage = self._check(internet=False, dns=False)
        self.assertFalse(outage["internet_reachable"])
        self.assertIn("No internet connectivity", outage["problems"])
        dns_failure = self._check(internet=True, dns=False)
        self.assertIn("DNS resolution failing", dns_failure["problems"][0])
        loss = self._check(internet=True, dns=True, loss=75)
        self.assertGreater(loss["packet_loss_pct"], 0)
        self.assertTrue(any("Packet loss" in problem for problem in loss["problems"]))

    def test_adapter_permission_or_inventory_errors_are_reported_without_crash(self):
        with patch.object(network_monitor, "tcp_probe", return_value=(True, 20)), \
             patch.object(network_monitor, "dns_probe", return_value=True), \
             patch.object(network_monitor, "get_active_adapters", return_value=[]), \
             patch.object(network_monitor, "get_network_adapter_details", return_value={"adapters": [], "errors": ["Permission denied"]}), \
             patch.object(network_monitor, "gateway_probe", return_value=None):
            result = network_monitor.check_network()
        self.assertEqual(result["adapter_errors"], ["Permission denied"])
        self.assertTrue(any("adapter" in problem.lower() for problem in result["problems"]))


class NetworkRepairSafetyTests(unittest.TestCase):
    def test_virtual_or_protected_adapter_is_never_selected(self):
        network = {"active_adapters": [
            {"name": "vEthernet (Default Switch)", "physical": True, "virtual": False}
        ]}
        name, reason = network_repair.choose_adapter(network)
        self.assertIsNone(name)
        self.assertIn("active physical", reason)

    def test_remote_session_blocks_adapter_restart_before_command(self):
        sample = sampled_network(internet=False, dns=False, gateway=False)
        with patch.object(network_repair, "NETWORK_ALLOW_ADAPTER_RESTART", True), \
             patch.object(network_repair, "remote_session_detected", return_value=True), \
             patch.object(network_repair, "run_command") as command:
            result = network_repair.step_restart_adapter(sample, True)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("remote session", result["detail"])
        command.assert_not_called()

    def test_ip_renewal_is_skipped_for_dns_only_failure(self):
        sample = sampled_network(internet=True, dns=False)
        with patch.object(network_repair, "choose_adapter") as choose, \
             patch.object(network_repair, "run_command") as command:
            result = network_repair.step_renew_ip(sample, True)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("DNS failure", result["detail"])
        choose.assert_not_called()
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
