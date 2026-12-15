import logging
import time

from spy.detector import FakeDetector
from spy.events import EventBus, SensorStatus
from spy.sensors.input import InputSensor


class BrokenDetector:
    def __init__(self, working_reads=0):
        self.reads = 0
        self.working_reads = working_reads

    def last_activity_ts(self):
        self.reads += 1
        if self.reads > self.working_reads:
            raise OSError("no input time")
        return 0.0


def wait_for(condition, seconds=5.0):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.005)
    return condition()


def test_each_new_input_time_gives_one_event():
    detector, events = FakeDetector(100.0), []
    sensor = InputSensor(detector, interval=60.0)  # polled by hand below
    sensor.start(events.append)
    try:
        sensor.poll()  # the input from before the start
        detector.bump(200.0)
        sensor.poll()
        sensor.poll()  # the same input again
        detector.bump(300.0)
        sensor.poll()
    finally:
        sensor.stop()

    assert [(e.ts, e.sensor, e.type) for e in events] == [
        (200.0, "input", "input.activity"),
        (300.0, "input", "input.activity"),
    ]
    assert all(not e.attrs for e in events)  # no keystroke content


def test_the_sensor_polls_on_its_own_thread_and_reaches_the_bus():
    detector = FakeDetector(1.0)
    bus = EventBus(is_armed=lambda: True)
    bus.start([InputSensor(detector, interval=0.01)])
    try:
        detector.bump(2.0)
        item = bus.get(timeout=5.0)
    finally:
        bus.stop()

    assert (item.ts, item.type) == (2.0, "input.activity")


def test_stop_is_prompt_and_safe_twice_or_without_a_start():
    InputSensor(FakeDetector(), interval=60.0).stop()
    sensor = InputSensor(FakeDetector(), interval=60.0)
    sensor.start(lambda event: None)

    started = time.monotonic()
    sensor.stop()
    sensor.stop()

    assert time.monotonic() - started < 1.0


def test_a_detector_that_cannot_be_read_is_reported_at_start():
    bus = EventBus(is_armed=lambda: True)

    bus.start([InputSensor(BrokenDetector(), interval=60.0)])

    assert bus.status() == (SensorStatus("input", False, "OSError"),)


def test_a_failing_poll_is_logged_once_and_polling_goes_on(caplog):
    detector = BrokenDetector(working_reads=1)
    sensor = InputSensor(detector, interval=0.001)

    with caplog.at_level(logging.ERROR, logger="spy.sensors.input"):
        sensor.start(lambda event: None)
        try:
            assert wait_for(lambda: detector.reads > 5)
        finally:
            sensor.stop()

    assert [r.message for r in caplog.records] == ["Input sensor failed"]
