"""The coverage gate for the core modules (NFR-16)."""

import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_core_coverage",
    Path(__file__).resolve().parent.parent / "tools" / "check_core_coverage.py",
)
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)


def _report(**percent):
    return {"files": {name: {"summary": {"percent_covered": p}} for name, p in percent.items()}}


def _root(tmp_path, *modules):
    for module in modules:
        path = tmp_path / module
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return tmp_path


def test_missing_core_modules_are_not_checked(tmp_path):
    assert gate.check(_report(), tmp_path) == []


def test_module_at_the_threshold_passes(tmp_path):
    root = _root(tmp_path, "spy/chain.py")
    assert gate.check({"files": {"spy/chain.py": {"summary": {"percent_covered": 80.0}}}}, root) == []


def test_module_below_the_threshold_fails(tmp_path):
    root = _root(tmp_path, "spy/store.py")
    failures = gate.check({"files": {"spy/store.py": {"summary": {"percent_covered": 79.9}}}}, root)
    assert len(failures) == 1 and "spy/store.py" in failures[0]


def test_module_absent_from_the_report_counts_as_zero(tmp_path):
    root = _root(tmp_path, "spy/rules.py")
    assert len(gate.check(_report(), root)) == 1


def test_windows_path_separators_in_the_report_are_accepted(tmp_path):
    root = _root(tmp_path, "spy/chain.py")
    report = {"files": {r"spy\chain.py": {"summary": {"percent_covered": 95.0}}}}
    assert gate.check(report, root) == []
