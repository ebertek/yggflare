"""Read-only web presentation and inventory integration tests."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import web


class WebTests(unittest.TestCase):
    def setUp(self):
        mock = patch.object(web, "snapshot", return_value=([], []))
        self.docker = mock.start()
        self.addCleanup(mock.stop)

    def test_local_macvlan_matches_saved_address_but_not_competing_mac(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-inventory").mkdir()
            state = root / "network-inventory/state.json"
            ip = "10.4.21.1"
            local = {ip: {"interface": "shim", "mac": "02:00:00:00:00:01"}}
            with (
                patch.object(web, "CONFIG", root),
                patch.object(web, "DATA", root),
                patch.object(web, "local_macvlan_interfaces", return_value=local),
            ):
                for mac, status in (
                    ("", "local interface"),
                    ("02:00:00:00:00:01", "local interface"),
                    ("02:00:00:00:00:02", "unmanaged"),
                ):
                    with self.subTest(mac=mac):
                        state.write_text(
                            json.dumps(
                                {"hosts": {ip: {"mac": mac, "ports": ["tcp/22"]}}}
                            )
                        )
                        host = web.model()["hosts"][0]
                        self.assertEqual(host["status"], status)
                        self.assertEqual(host["observed_ports"], ["tcp/22"])
                        if status == "local interface":
                            self.assertEqual(host["device_class"], "network")
                            self.assertEqual(host["interface"], "shim")

    def test_operator_views_escape_evidence_and_offer_read_only_links(self):
        data = {"network_state": {}, "job_status": None}

        def service_loader():
            return {
                "items": [
                    {
                        "project": "core",
                        "service": "demo",
                        "container_name": "demo",
                        "hostname": "<script>alert(1)</script>",
                        "aliases": ["demo.invalid"],
                    }
                ]
            }

        html = web.render("services", data, service_loader=service_loader)
        self.assertIn("Docker services", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("view=ingress", html)
        self.assertIn(
            "Scheduled jobs", web.render("operations", data, {"view": ["jobs"]})
        )
        self.assertIn("Cloudflare audit findings", web.render("assurance", data))

    def test_traefik_view_reads_saved_data_only(self):
        result = {
            "available": True,
            "fresh": True,
            "items": [
                {
                    "kind": "routers",
                    "name": "demo@docker",
                    "literal_hosts": ["demo.invalid"],
                    "rule": "never-export",
                }
            ],
        }
        with patch("mcp_server.saved_traefik", return_value=result):
            html = web.render("traefik", {}, {"view": ["routes"]})
        self.assertIn("demo@docker", html)
        self.assertIn("demo.invalid", html)
        self.assertNotIn("never-export", html)

    def test_integrations_views_use_saved_projection(self):
        with patch(
            "mcp_server.saved_integration",
            side_effect=lambda *_: {
                "available": True,
                "fresh": True,
                "items": [
                    {
                        "kind": "stacks",
                        "name": "<script>alert(9)</script>",
                        "secret": "never-export",
                    }
                ],
            },
        ):
            html = web.render("komodo", {}, {"view": ["stacks"]})
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("never-export", html)
            self.assertNotIn("<script>alert(9)</script>", html)
            self.assertIn(
                "Kuma exported monitors", web.render("kuma", {}, {"view": ["monitors"]})
            )

    def test_finding_pagination_rejects_changed_snapshot(self):
        html = web.render(
            "findings",
            {"network_state": {}},
            {"offset": ["50"], "snapshot_id": ["old"]},
        )
        self.assertIn("Result set changed", html)
        self.assertIn("restart pagination", html)

    def test_probe_view_uses_saved_projection(self):
        with patch(
            "mcp_server.saved_probes",
            return_value={
                "available": True,
                "items": [
                    {
                        "target": "demo",
                        "status": "response_received",
                        "http_status": 302,
                        "private": "never-export",
                    }
                ],
            },
        ):
            html = web.render("probes", {}, {"view": ["results"]})
            self.assertIn("response_received", html)
            self.assertNotIn("never-export", html)

    def test_web_bind_requires_numeric_ipv4_or_ipv6(self):
        for address, family in (
            ("127.0.0.1", 4),
            ("0.0.0.0", 4),
            ("10.4.21.1", 4),
            ("::1", 6),
            ("::", 6),
            ("fd00::12", 6),
        ):
            with self.subTest(address=address):
                self.assertEqual(web.validated_bind_address(address).version, family)
        for bad in (
            "yggflare.ygg.nu",
            "localhost",
            "",
            "127.0.0.1:8787",
            "127.0.0.1\nX-Injected: yes",
            "fe80::1%eth0",
        ):
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(ValueError, "numeric IPv4/IPv6"),
            ):
                web.validated_bind_address(bad)

    def test_web_serve_binds_explicit_ipv4_address(self):
        with (
            patch.dict(
                "os.environ",
                {
                    "YGGFLARE_WEB_BIND": "10.4.21.1",
                    "YGGFLARE_WEB_PORT": "8787",
                    "YGGFLARE_METRICS_ENABLED": "true",
                },
                clear=True,
            ),
            patch.object(web, "ThreadingHTTPServer") as server,
            patch.object(web, "IPv6ThreadingHTTPServer") as ipv6,
        ):
            web.serve()
        server.assert_called_once_with(("10.4.21.1", 8787), web.Handler)
        ipv6.assert_not_called()

    def test_web_serve_uses_ipv6_address_family(self):
        with (
            patch.dict(
                "os.environ",
                {
                    "YGGFLARE_WEB_BIND": "::1",
                    "YGGFLARE_WEB_PORT": "8787",
                    "YGGFLARE_METRICS_ENABLED": "false",
                },
                clear=True,
            ),
            patch.object(web, "ThreadingHTTPServer") as ipv4,
            patch.object(web, "IPv6ThreadingHTTPServer") as ipv6,
        ):
            web.serve()
        ipv6.assert_called_once_with(("::1", 8787), web.Handler)
        ipv4.assert_not_called()
        self.assertEqual(
            web.IPv6ThreadingHTTPServer.address_family, web.socket.AF_INET6
        )

    def test_web_rejects_hostname_before_opening_listener(self):
        with (
            patch.dict("os.environ", {"YGGFLARE_WEB_BIND": "not-an-ip"}),
            patch.object(web, "ThreadingHTTPServer") as server,
            self.assertRaises(ValueError),
        ):
            web.serve()
        server.assert_not_called()

    def test_docker_rows_replace_unmanaged_and_sort_all_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-inventory").mkdir()
            addresses = [
                "10.4.21.100",
                "10.4.21.10",
                "10.4.21.99",
                "10.4.21.9",
                "10.4.21.224",
                "10.4.21.32",
            ]
            (root / "network-inventory/state.json").write_text(
                json.dumps({"hosts": {ip: {"ports": ["tcp/443"]} for ip in addresses}})
            )
            self.docker.return_value = (
                [
                    {
                        "hostname": "docker-" + ip,
                        "ipv4": ip,
                        "ipv6": "fd00::1",
                        "mac": "",
                        "aliases": ["alias"],
                        "ports": ["tcp/80"],
                        "status": "docker running",
                        "description": "Docker service",
                        "source": "Compose",
                    }
                    for ip in addresses
                ],
                [],
            )
            with patch.object(web, "CONFIG", root), patch.object(web, "DATA", root):
                data = web.model()
            expected = [
                "10.4.21.9",
                "10.4.21.10",
                "10.4.21.32",
                "10.4.21.99",
                "10.4.21.100",
                "10.4.21.224",
            ]
            self.assertEqual([h["ipv4"] for h in data["hosts"]], expected)
            self.assertTrue(all(h["status"] == "docker running" for h in data["hosts"]))
            self.assertTrue(
                all(h["observed_ports"] == ["tcp/443"] for h in data["hosts"])
            )
            html = web.render("inventory", data)
            self.assertLess(html.index("10.4.21.32/27"), html.index("10.4.21.224/27"))
            self.assertIn('data-sort="4:', html)
            self.assertIn('data-sort="6:', html)
            ports = web.render("ports", data)
            self.assertLess(
                ports.index("docker-10.4.21.9<"), ports.index("docker-10.4.21.10<")
            )

    def test_invalid_address_does_not_break_render(self):
        data = {
            "hosts": [
                {
                    "hostname": "host",
                    "ipv4": "",
                    "ipv6": "",
                    "mac": "",
                    "aliases": [],
                    "ports": [],
                    "subnet": "Unassigned",
                    "description": "",
                    "status": "docker declared",
                }
            ],
            "scanned_at": "",
        }
        self.assertIn("Unassigned", web.render("inventory", data))

    @unittest.skipUnless(shutil.which("node"), "Node required for browser-script test")
    def test_browser_numeric_sort_and_direction_toggle(self):
        script = (
            """
const assert = require('node:assert/strict');
let current = [];
const body = {querySelectorAll:()=>current, replaceChildren:(...rows)=>{current=rows;}};
let click;
const th = {dataset:{col:'0'},addEventListener:(event,fn)=>{click=fn;},closest:()=>table,removeAttribute:()=>{},setAttribute:()=>{}};
const table = {querySelector:()=>body,querySelectorAll:()=>[th]};
global.document = {querySelector:()=>null,querySelectorAll:(selector)=>selector==='th[data-col]'?[th]:[]};
"""
            + web.SCRIPT
            + """
function row(text,n){return {cells:[{textContent:text,dataset:{sort:'4:'+String(n).padStart(39,'0')+':032'}}]};}
current=[row('10.4.21.100',100),row('10.4.21.10',10),row('10.4.21.9',9),row('10.4.21.99',99)];
click();assert.deepEqual(current.map(r=>r.cells[0].textContent),['10.4.21.9','10.4.21.10','10.4.21.99','10.4.21.100']);
click();assert.deepEqual(current.map(r=>r.cells[0].textContent),['10.4.21.100','10.4.21.99','10.4.21.10','10.4.21.9']);
"""
        )
        subprocess.run([shutil.which("node"), "-e", script], check=True, timeout=10)

    def test_invalid_ip_sort_attribute_cannot_inject_html(self):
        html = web.table(["IP"], [['" onmouseover="alert(1)']])
        self.assertNotIn(' onmouseover="', html)
        self.assertIn("&quot;", html)

    def test_inventory_groups_and_escapes_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "config"
            state = root / "data"
            (state / "network-inventory").mkdir(parents=True)
            config.mkdir()
            inventory = {
                "version": 1,
                "hosts": [
                    {
                        "hostname": "test.ygg.nu",
                        "ipv4": "10.4.20.34",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "notes": "<script>alert(1)</script>",
                        "ports": [{"protocol": "tcp", "port": 443}],
                    }
                ],
            }
            (config / "static-hosts.json").write_text(json.dumps(inventory))
            observed = {
                "scanned_at": "2026-11-02T18:00:00Z",
                "hosts": {
                    "10.4.20.34": {"mac": "aa:bb:cc:dd:ee:ff", "ports": ["tcp/443"]}
                },
                "advertisements": ["example.local|_http._tcp|80"],
            }
            (state / "network-inventory/state.json").write_text(json.dumps(observed))
            (state / "managed-hosts.json").write_text(
                '{"version":1,"hosts":{"test.ebi.nu":{}}}'
            )
            with patch.object(web, "CONFIG", config), patch.object(web, "DATA", state):
                data = web.model()
            self.assertEqual(data["hosts"][0]["subnet"], "10.4.20.32/27")
            self.assertEqual(data["hosts"][0]["status"], "seen")
            html = web.render("inventory", data)
            self.assertIn("10.4.20.32/27", html)
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("test.ebi.nu", web.render("cloudflare", data))

    def test_unknown_observed_host_is_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "config"
            state = root / "data"
            (state / "network-inventory").mkdir(parents=True)
            config.mkdir()
            (config / "static-hosts.json").write_text('{"version":1,"hosts":[]}')
            observed = {
                "hosts": {"10.4.21.207": {"mac": "7e:92:e2:7a:5f:77", "ports": []}},
            }
            (state / "network-inventory/state.json").write_text(json.dumps(observed))
            with patch.object(web, "CONFIG", config), patch.object(web, "DATA", state):
                data = web.model()
            self.assertEqual(data["hosts"][0]["status"], "unmanaged")
            self.assertIn("10.4.21.192/27", web.render("inventory", data))

    def test_inventory_grouping_is_configurable_across_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-inventory").mkdir()
            (root / "static-hosts.json").write_text(
                '{"hosts":[{"hostname":"fixture.example","ipv4":"10.4.20.32"}]}'
            )
            (root / "network-inventory/state.json").write_text(
                '{"hosts":{"10.4.20.31":{}}}'
            )
            self.docker.return_value = (
                [{"ipv4": "10.4.21.127", "hostname": "container.example"}],
                [],
            )
            with (
                patch.object(web, "CONFIG", root),
                patch.object(web, "DATA", root),
                patch.object(web, "local_macvlan_interfaces", return_value={}),
                patch.dict(os.environ, {"YGGFLARE_WEB_IPV4_GROUP_PREFIX": "23"}),
            ):
                hosts = web.model()["hosts"]
                self.assertEqual(
                    {item["ipv4"]: item["subnet"] for item in hosts},
                    {
                        "10.4.20.31": "10.4.20.0/23",
                        "10.4.20.32": "10.4.20.0/23",
                        "10.4.21.127": "10.4.20.0/23",
                    },
                )
                self.assertEqual(self.docker.call_args.args[1], web.NETWORK)
            with patch.dict(os.environ, {"YGGFLARE_WEB_IPV4_GROUP_PREFIX": "33"}):
                with self.assertRaisesRegex(
                    ValueError, "YGGFLARE_WEB_IPV4_GROUP_PREFIX"
                ):
                    web.model()

    def test_discovery_shows_confidence_and_escaped_history_without_merging(self):
        history = {
            "inventory:server.example": {
                "label": "server.example",
                "confidence": "high",
                "status": "observed",
                "current_addresses": ["10.4.20.10"],
                "addresses": ["10.4.20.10", "10.4.20.11"],
                "name_hints": ["<script>hint</script>.local"],
                "note": "Correlated with declared inventory",
                "first_seen": "2026-11-01T10:00:00Z",
                "last_seen": "2026-11-02T10:00:00Z",
                "seen_scans": 2,
            }
        }
        data = {
            "discovery_devices": [],
            "network_state": {
                "identity_history": history,
                "identity_conflicts": [
                    {
                        "address": "10.4.20.1",
                        "macs": ["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"],
                        "reasons": ["Multiple MAC claims"],
                    }
                ],
                "identity_changes": [
                    {
                        "observed_at": "2026-11-02T10:00:00Z",
                        "kind": "new-address",
                        "identity": "inventory:server.example",
                        "description": "server.example also observed at 10.4.20.11",
                    }
                ],
                "supplemental": {"records": [], "warnings": []},
            },
        }
        html = web.render("discovery", data)
        self.assertIn("Evidence-based device identities", html)
        self.assertIn("server.example", html)
        self.assertIn("10.4.20.11", html)
        self.assertIn("Unresolved identity conflicts", html)
        self.assertIn("&lt;script&gt;hint&lt;/script&gt;", html)
        self.assertNotIn("<script>hint</script>", html)
        drift = web.render("drift", data)
        self.assertIn("Device identity timeline", drift)
        self.assertIn("new-address", drift)

    def test_drift_shows_pending_confirmations_without_escaping_gaps(self):
        data = {
            "network_state": {
                "reported": {},
                "recent_events": [],
                "alert_pending_confirmations": [
                    "NEW DNS-SD <untrusted>.local|_http._tcp|8080 (1/2 scans)"
                ],
            }
        }
        html = web.render("drift", data)
        self.assertIn("Awaiting repeat observation", html)
        self.assertIn("&lt;untrusted&gt;.local", html)
        self.assertNotIn("<untrusted>.local", html)

    def test_discovery_groups_ipv4_ipv6_and_multiple_interfaces_by_mac(self):
        data = {
            "hosts": [],
            "discovery_devices": [
                {
                    "hostname": "printer.ygg.nu",
                    "ipv4": "10.4.20.34",
                    "mac": "aa:bb:cc:dd:ee:ff",
                }
            ],
            "network_state": {
                "supplemental": {
                    "observed_at": "2026-11-03T19:00:00Z",
                    "records": [
                        {
                            "ip": "10.4.20.34",
                            "interface": "enp86s0",
                            "source": "ARP reply",
                            "detail": "aa:bb:cc:dd:ee:ff",
                        },
                        {
                            "ip": "10.4.20.34",
                            "interface": "macvlan1-host",
                            "source": "Neighbor cache",
                            "detail": "aa:bb:cc:dd:ee:ff (STALE)",
                        },
                        {
                            "ip": "fd0e:be00:da00:20::34",
                            "interface": "enp86s0",
                            "source": "NDP reply",
                            "detail": "aa:bb:cc:dd:ee:ff",
                        },
                        {
                            "ip": "fd0e:be00:da00:20::34",
                            "interface": "enp86s0",
                            "source": "Nmap IPv6",
                            "detail": "tcp/443 https",
                        },
                    ],
                }
            },
        }
        html = web.render("discovery", data)
        self.assertEqual(html.count('data-group="1"'), 1)
        self.assertIn("printer.ygg.nu · 4 evidence records", html)
        self.assertIn("fd0e:be00:da00:20::34", html)
        self.assertIn("macvlan1-host", html)
        self.assertIn("tcp/443 https", html)

    def test_discovery_keeps_competing_macs_and_uncorrelated_ipv6_separate(self):
        data = {
            "hosts": [],
            "discovery_devices": [
                {
                    "hostname": "router.ygg.nu",
                    "ipv4": "10.4.20.1",
                    "mac": "aa:aa:aa:aa:aa:aa",
                }
            ],
            "network_state": {
                "supplemental": {
                    "records": [
                        {
                            "ip": "10.4.20.1",
                            "interface": "enp86s0",
                            "source": "Neighbor cache",
                            "detail": "aa:aa:aa:aa:aa:aa (STALE)",
                        },
                        {
                            "ip": "10.4.20.1",
                            "interface": "macvlan1-host",
                            "source": "ARP reply",
                            "detail": "bb:bb:bb:bb:bb:bb",
                        },
                        {
                            "ip": "fd0e:be00:da00:20::8888",
                            "interface": "enp86s0",
                            "source": "Nmap IPv6",
                            "detail": "tcp/80 http",
                        },
                    ]
                }
            },
        }
        html = web.render("discovery", data)
        self.assertEqual(html.count('data-group="1"'), 2)
        self.assertIn("Conflicting identity: 10.4.20.1", html)
        self.assertIn("aa:aa:aa:aa:aa:aa", html)
        self.assertIn("bb:bb:bb:bb:bb:bb", html)
        self.assertIn("Unassigned address: fd0e:be00:da00:20::8888", html)

    def test_discovery_preserves_link_only_evidence_and_escapes_it(self):
        data = {
            "discovery_devices": [],
            "network_state": {
                "supplemental": {
                    "records": [
                        {
                            "ip": "",
                            "interface": "enp86s0",
                            "source": "LLDP",
                            "detail": "<script>neighbor</script>",
                        }
                    ]
                }
            },
        }
        html = web.render("discovery", data)
        self.assertIn("Link neighbour: enp86s0", html)
        self.assertIn("&lt;script&gt;neighbor&lt;/script&gt;", html)
        self.assertNotIn("<script>neighbor</script>", html)


if __name__ == "__main__":
    unittest.main()
