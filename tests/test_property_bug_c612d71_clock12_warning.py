"""Property test for c612d71 (#73): the 12-hour-clock warning names only a Timestamp cell that parsed.

Bug: flow_metrics.read_flows named the first d/m/Y cell with hour <= 8 even when parse_ts could not
read it (month 13 in a day-first cell), so the warning quoted a value the script never used.
Property: the "hour <= 8" warning, when printed, quotes the first cell that both parses and has a
slashed hour <= 8; when no cell does, no such warning is printed.
"""

from __future__ import annotations

import importlib.util
import io
import tempfile
from contextlib import redirect_stderr
from pathlib import Path

from hypothesis import example, given, settings
from hypothesis import strategies as st

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "mmt-rule-generator"
    / "scripts"
    / "flow_metrics.py"
)


def _load():
    spec = importlib.util.spec_from_file_location("flow_metrics_prop_c612d71", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FM = _load()

# Day-first cells; month 13-31 makes the cell unparseable while keeping the slashed-hour shape.
slashed = st.builds(
    lambda d, m, y, h, mi: f"{d:02d}/{m:02d}/{y} {h}:{mi:02d}",
    st.integers(1, 28),
    st.integers(1, 31),
    st.integers(2000, 2030),
    st.integers(0, 23),
    st.integers(0, 59),
)
epoch = st.integers(1_500_000_000, 1_800_000_000).map(str)
iso = st.builds(
    lambda y, h: f"{y}-06-15 {h:02d}:00:00", st.integers(2000, 2030), st.integers(0, 23)
)
cells = st.lists(st.one_of(slashed, slashed, epoch, iso), min_size=1, max_size=8)


def _warning(cells_: list[str]) -> list[str]:
    header = "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
    body = "".join(
        f"10.0.0.1,{40000 + i},10.0.0.2,22,6,{c},PortScan\n"
        for i, c in enumerate(cells_)
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "flows.csv"
        path.write_text(header + body, encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            FM.read_flows(str(path))
    return [line for line in err.getvalue().splitlines() if "hour <= 8" in line]


@settings(max_examples=150, derandomize=True, deadline=None)
@given(cells)
@example(["07/13/2017 3:30", "18/11/2025 4:15"])
@example(["07/13/2017 3:30"])
def test_clock12_warning_names_the_first_parsed_ambiguous_cell(cells_):
    lines = _warning(cells_)
    expected = next(
        (c for c in cells_ if FM.parse_ts(c) is not None and FM.clock12_ambiguous(c)),
        None,
    )
    if expected is None:
        assert lines == []
    else:
        assert len(lines) == 1
        assert f"'{expected}'" in lines[0]
