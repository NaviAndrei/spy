from spy.state import State, StateStore


def test_state_defaults_disarmed(tmp_path):
    store = StateStore(tmp_path / "state.json")
    state = store.load()
    assert state.armed is False
    assert state.last_alert_ts == 0.0


def test_arm_and_disarm_roundtrip(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    assert store.load().armed is True
    store.disarm()
    assert store.load().armed is False


def test_cooldown_boundary():
    state = State(armed=True, last_alert_ts=100.0)
    assert state.in_cooldown(now=159.9, cooldown_seconds=60) is True
    assert state.in_cooldown(now=160.0, cooldown_seconds=60) is False
    assert state.in_cooldown(now=200.0, cooldown_seconds=60) is False


def test_never_alerted_not_in_cooldown():
    state = State(armed=True, last_alert_ts=0.0)
    assert state.in_cooldown(now=1000.0, cooldown_seconds=60) is False
