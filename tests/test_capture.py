import sys
import threading
import time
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

    offline = capture.locate(capture.local_details())
    online = capture.locate(capture.local_details())

    assert (offline.public_ip, offline.location) == ("unavailable", "unavailable")
    assert (online.public_ip, online.location) == ("1.2.3.4", "Cluj, RO")
    assert get.call_count == 2


def test_lookup_that_never_answers_is_given_up(monkeypatch):
    let_go = threading.Event()

    def hang(*_args, **_kwargs):
        let_go.wait(10)
        raise requests.ConnectionError

    monkeypatch.setattr(capture.requests, "get", hang)
    monkeypatch.setattr(capture, "LOOKUP_DEADLINE_SECONDS", 0.2)
    started = time.monotonic()
    try:
        details = capture.locate(capture.local_details())
        assert time.monotonic() - started < 5
        assert (details.public_ip, details.location) == ("unavailable", "unavailable")
    finally:
        let_go.set()


def test_unexpected_lookup_answer_counts_as_unavailable(monkeypatch):
    answer = MagicMock()
    answer.json.return_value = ["not", "an", "object"]
    monkeypatch.setattr(capture.requests, "get", lambda *a, **k: answer)

    assert capture.locate(capture.local_details()).public_ip == "unavailable"


@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows display")
def test_screenshot_uses_no_deprecated_call(monkeypatch):
    # A blank 2x2 frame stands in for the screen, so nothing on it is captured.
    frame = SimpleNamespace(rgb=bytes(12), size=(2, 2))
    monkeypatch.setattr(mss.MSS, "grab", lambda _self, _monitor: frame)
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        result = capture.take_screenshot()

    assert [str(w.message) for w in seen if w.category is DeprecationWarning] == []
    assert result.startswith(b"\x89PNG")
