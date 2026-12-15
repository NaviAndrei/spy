import logging
import threading
import time

import pytest

from spy.events import QUEUE_SIZE, Event, EventBus, SensorStatus
from spy.store import Store


class FakeSensor:
    def __init__(self, name="device", fail_start=False, fail_stop=False):
        self.name = name
        self.fail_start = fail_start
        self.fail_stop = fail_stop
        self.emit = None
        self.stops = 0

    def start(self, emit):
        if self.fail_start:
            raise OSError("C:/Users/someone/secret-name")
        self.emit = emit

    def stop(self):
        self.stops += 1
        if self.fail_stop:
            raise RuntimeError("stuck")


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make_bus(armed=True, **kwargs):
    return EventBus(is_armed=lambda: armed, **kwargs)


def event(number=0, sensor="input"):
    return Event(1.0, sensor, "test.event", {"n": str(number)})


def drain(bus):
    events = []
    while (item := bus.get()) is not None:
        events.append(item)
    return events


def test_a_thousand_events_in_ten_seconds_are_all_delivered():
    bus = make_bus()
    sensor = FakeSensor()
    bus.start([sensor])
    received = []

    def read():
        while len(received) < 1000:
            item = bus.get(timeout=1.0)
            if item is None:
                return
            received.append(item)

    reader = threading.Thread(target=read)
    started = time.monotonic()
    reader.start()
    for number in range(1000):
        sensor.emit(event(number))
    reader.join(10.0)

    assert time.monotonic() - started < 10.0
    assert [item.attrs["n"] for item in received] == [str(n) for n in range(1000)]


def test_the_default_queue_holds_ten_thousand_events():
    bus = make_bus()
    for number in range(QUEUE_SIZE + 1):
        bus.emit(event(number))

    events = drain(bus)

    assert QUEUE_SIZE == 10_000
    assert [e.type for e in events].count("test.event") == QUEUE_SIZE
    assert [e.attrs["count"] for e in events if e.type == "self.dropped"] == ["1"]


def test_full_queue_does_not_block_and_reports_the_count_once_there_is_room():
    clock = Clock()
    bus = make_bus(maxsize=2, clock=clock)
    for number in range(5):
        bus.emit(event(number))  # returns although nothing reads

    first = bus.get()  # makes room
    report = bus.get()

    assert first.attrs["n"] == "0"
    assert (report.sensor, report.type, report.ts) == ("self", "self.dropped", 1000.0)
    assert report.attrs == {"count": "3"}
    assert [e.attrs["n"] for e in drain(bus)] == ["1"]


def test_a_continuous_flood_yields_one_report_per_interval():
    clock = Clock()
    bus = make_bus(maxsize=2, clock=clock, report_interval=60.0)
    reports = []
    for _ in range(500):  # the queue is refilled faster than it is read
        for number in range(3):
            bus.emit(event(number))
        item = bus.get()
        if item.type == "self.dropped":
            reports.append(item)
        clock.now += 0.1  # 50 seconds in all

    assert len(reports) == 1

    clock.now += 60.0
    later = bus.get()

    assert later.type == "self.dropped"
    assert int(later.attrs["count"]) > 900  # nothing lost from the count


def test_disarmed_events_from_sensors_that_watch_the_user_are_not_kept():
    bus = make_bus(armed=False)
    for sensor in ("input", "session", "device", "process"):
        bus.emit(event(sensor=sensor))

    assert bus.get() is None


def test_a_self_event_is_stored_while_disarmed(tmp_path):
    bus = make_bus(armed=False)
    bus.emit(Event(5.0, "self", "self.tamper", {"what": "state"}))
    store = Store(tmp_path / "spy.db")
    try:
        item = bus.get()
        stored = store.create_event(item.ts, item.sensor, item.type, item.attrs)
        assert store.get_event(stored.id).attrs == {"what": "state"}
    finally:
        store.close()


def test_the_armed_state_is_read_at_every_event():
    armed = [False]
    bus = EventBus(is_armed=lambda: armed[0])
    bus.emit(event(1))
    armed[0] = True
    bus.emit(event(2))

    assert [e.attrs["n"] for e in drain(bus)] == ["2"]


def test_a_sensor_that_fails_to_start_leaves_the_others_running(caplog):
    bad, good = FakeSensor("session", fail_start=True), FakeSensor("device")
    bus = make_bus()

    with caplog.at_level(logging.ERROR, logger="spy.events"):
        bus.start([bad, good])
    good.emit(event(sensor="device"))

    assert bus.get() is not None
    assert bus.status() == (
        SensorStatus("session", False, "OSError"),
        SensorStatus("device", True, None),
    )
    record = caplog.records[0]
    assert (record.sensor, record.error) == ("session", "OSError")
    assert "secret-name" not in caplog.text


def test_stop_keeps_queued_events_and_can_be_called_twice():
    stuck, good = FakeSensor("session", fail_stop=True), FakeSensor("device")
    bus = make_bus()
    bus.start([stuck, good])
    good.emit(event(1))

    started = time.monotonic()
    bus.stop()
    bus.stop()
    good.emit(event(2))  # too late

    assert time.monotonic() - started < 1.0
    assert (stuck.stops, good.stops) == (1, 1)
    assert [e.attrs["n"] for e in drain(bus)] == ["1"]


def test_odd_attribute_text_is_carried_unchanged_and_not_logged(caplog):
    text = "x" * 100_000 + "\x00\r\n\x1b[31m"
    bus = make_bus(maxsize=1)

    with caplog.at_level(logging.DEBUG):
        bus.emit(Event(1.0, "device", "device.arrival", {"id": text}))
        bus.emit(Event(1.0, "device", "device.arrival", {"id": text}))
        first, report = bus.get(), bus.get()

    assert first.attrs["id"] == text
    assert report.type == "self.dropped"
    assert "xxxx" not in caplog.text


def test_an_event_cannot_be_changed_after_it_is_made():
    attrs = {"id": "a"}
    item = Event(1.0, "device", "device.arrival", attrs)
    attrs["id"] = "b"

    assert item.attrs == {"id": "a"}
    with pytest.raises(TypeError):
        item.attrs["id"] = "c"
    with pytest.raises(AttributeError):
        item.ts = 2.0
