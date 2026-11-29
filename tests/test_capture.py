from unittest.mock import MagicMock

import requests

from spy import capture


def test_each_alert_looks_up_the_location_again(monkeypatch):
    ok = MagicMock()
    ok.json.return_value = {"ip": "1.2.3.4", "city": "Cluj", "country": "RO"}
    get = MagicMock(side_effect=[requests.ConnectionError(), ok])
    monkeypatch.setattr(capture.requests, "get", get)

    offline = capture.gather_details()
    online = capture.gather_details()

    assert (offline.public_ip, offline.location) == ("unavailable", "unavailable")
    assert (online.public_ip, online.location) == ("1.2.3.4", "Cluj, RO")
    assert get.call_count == 2
