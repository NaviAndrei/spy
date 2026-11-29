import sys
import warnings
from types import SimpleNamespace
from unittest.mock import MagicMock

import mss
import pytest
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


@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows display")
def test_screenshot_uses_no_deprecated_call(tmp_path, monkeypatch):
    # A blank 2x2 frame stands in for the screen, so nothing on it is captured.
    frame = SimpleNamespace(rgb=bytes(12), size=(2, 2))
    monkeypatch.setattr(mss.MSS, "grab", lambda _self, _monitor: frame)
    out = tmp_path / "shot.png"

    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        result = capture.take_screenshot(out)

    assert [str(w.message) for w in seen if w.category is DeprecationWarning] == []
    assert result == out and out.is_file()
