"""Bounded legacy client configuration reads use the selected site only."""

import unittest
from unittest.mock import patch

from unifi_api import get_client_configurations

SITE = "12345678-1234-1234-1234-123456789abc"
CONFIG = ("192.168.10.1", 443, SITE, "gateway.example.net")


class ClientConfigurationTests(unittest.TestCase):
    def test_selected_reference(self):
        sites = [{"id": SITE, "internalReference": "default"}]
        with (
            patch("unifi_api.all_rows", return_value=sites),
            patch(
                "unifi_api._get_json",
                return_value={"meta": {"rc": "ok"}, "data": [{"mac": "example"}]},
            ) as request,
        ):
            self.assertEqual(
                get_client_configurations(CONFIG, "test-key", SITE),
                [{"mac": "example"}],
            )
            request.assert_called_once_with(
                CONFIG, "test-key", "/proxy/network/api/s/default/rest/user"
            )

    def test_invalid_reference_is_not_requested(self):
        with (
            patch(
                "unifi_api.all_rows",
                return_value=[{"id": SITE, "internalReference": "../other"}],
            ),
            patch("unifi_api._get_json") as request,
            self.assertRaises(ValueError),
        ):
            get_client_configurations(CONFIG, "test-key", SITE)
        request.assert_not_called()

    def test_api_error_is_not_an_empty_collection(self):
        with (
            patch(
                "unifi_api.all_rows",
                return_value=[{"id": SITE, "internalReference": "default"}],
            ),
            patch(
                "unifi_api._get_json",
                return_value={"meta": {"rc": "error"}, "data": []},
            ),
            self.assertRaises(ValueError),
        ):
            get_client_configurations(CONFIG, "test-key", SITE)
