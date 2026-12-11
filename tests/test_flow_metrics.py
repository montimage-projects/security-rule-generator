"""#71 AC7: flow_metrics.py scores a run's alerts at flow level against a labelled CSV."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from helpers import REAL_SKILLS

SCRIPT = REAL_SKILLS / "mmt-rule-generator" / "scripts" / "flow_metrics.py"

FLOWS = """Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label
10.0.0.1,40000,10.0.0.2,22,6,1700000000,PortScan
10.0.0.1,40001,10.0.0.2,23,6,1700000001,PortScan
10.0.0.1,40002,10.0.0.2,25,6,1700000002,PortScan
10.0.0.5,80,10.0.0.9,51000,6,1700000003,BENIGN
10.0.0.9,53,10.0.0.5,5353,17,1700000004,
"""


def load_module():
    spec = importlib.util.spec_from_file_location("flow_metrics", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def alert(prop, attrs_list, ts="1700000005"):
    """An mmt-security alert line: events = list of [[name, value], ...] dicts."""
    events = {
        f"event_{i + 1}": {
            "timestamp": 1700000000.0 + i,
            "counter": i + 1,
            "attributes": attrs,
        }
        for i, attrs in enumerate(attrs_list)
    }
    return f'10,0,"",{ts},{prop},"detected","attack","demo",{json.dumps(events)}\n'


def run_cli(
    module,
    tmp_path: Path,
    alerts: str,
    flows: str = FLOWS,
    extra: list[str] | None = None,
):
    a = tmp_path / "alerts.csv"
    f = tmp_path / "flows.csv"
    a.write_text(alerts, encoding="utf-8")
    f.write_text(flows, encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = module.main([str(a), str(f)] + list(extra or []))
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def fm():
    return load_module()


def test_single_packet_alert_marks_one_attack_flow(fm, tmp_path):
    attrs = [
        ["ip.src", "10.0.0.1"],
        ["ip.dst", "10.0.0.2"],
        ["tcp.src_port", 40000],
        ["tcp.dest_port", 22],
    ]
    code, out, _ = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "flows: 5 (attack 3, benign 2)" in out
    assert "TP: 1  FP: 0  FN: 2  TN: 2" in out
    assert "precision: 1.000  recall: 0.333" in out
    assert "unmapped: 0" in out


def test_alerts_match_flows_in_both_directions(fm, tmp_path):
    # the alert fires on the server's reply direction of the labelled flow
    attrs = [
        ["ip.src", "10.0.0.2"],
        ["ip.dst", "10.0.0.1"],
        ["tcp.src_port", 22],
        ["tcp.dest_port", 40000],
    ]
    code, out, _ = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "TP: 1  FP: 0" in out


def test_a_chain_alert_covers_every_flow_its_events_hit(fm, tmp_path):
    e1 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 22]]
    e2 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 23]]
    e3 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 25]]
    code, out, _ = run_cli(fm, tmp_path, alert(903, [e1, e2, e3]))

    assert code == 0
    assert "TP: 3  FP: 0  FN: 0" in out
    assert "recall: 1.000" in out


def test_an_alert_on_a_benign_flow_is_a_false_positive(fm, tmp_path):
    attrs = [
        ["ip.src", "10.0.0.5"],
        ["ip.dst", "10.0.0.9"],
        ["tcp.src_port", 80],
        ["tcp.dest_port", 51000],
    ]
    code, out, _ = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "TP: 0  FP: 1  FN: 3  TN: 1" in out
    assert "precision: 0.000" in out
    assert "false alerts (FP):" in out and "BENIGN" in out


def test_an_unmappable_alert_is_counted_separately(fm, tmp_path):
    no_ips = alert(56, [[["http.method", "POST"], ["http.uri", "/x"]]])
    no_flow = alert(
        56,
        [[["ip.src", "192.168.9.9"], ["ip.dst", "192.168.9.10"], ["tcp.dest_port", 1]]],
    )
    code, out, _ = run_cli(fm, tmp_path, no_ips + no_flow)

    assert code == 0
    assert "unmapped: 2" in out
    assert "no ip.src/ip.dst attribute" in out
    assert "no matching flow" in out
    assert "TP: 0  FP: 0  FN: 3  TN: 2" in out


def test_only_ips_matches_the_flows_of_the_pair(fm, tmp_path):
    attrs = [["ip.src", "10.0.0.9"], ["ip.dst", "10.0.0.5"]]
    code, out, _ = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    # both flows between the pair, in either direction
    assert "TP: 0  FP: 2  FN: 3  TN: 0" in out


def test_repeated_tuples_are_settled_by_the_nearest_timestamp(fm, tmp_path):
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,1700000000,BENIGN\n"
        "10.0.0.1,40000,10.0.0.2,22,6,1700000100,PortScan\n"
    )
    events = {
        "event_1": {
            "timestamp": 1700000099.0,
            "counter": 1,
            "attributes": [
                ["ip.src", "10.0.0.1"],
                ["ip.dst", "10.0.0.2"],
                ["tcp.src_port", 40000],
                ["tcp.dest_port", 22],
            ],
        }
    }
    line = f'10,0,"",1700000110,56,"detected","attack","demo",{json.dumps(events)}\n'
    code, out, _ = run_cli(fm, tmp_path, line, flows)

    assert code == 0
    assert "TP: 1  FP: 0  FN: 0  TN: 1" in out


def test_the_rule_option_filters_to_one_property_id(fm, tmp_path):
    attrs = [
        ["ip.src", "10.0.0.1"],
        ["ip.dst", "10.0.0.2"],
        ["tcp.src_port", 40000],
        ["tcp.dest_port", 22],
    ]
    code, out, _ = run_cli(
        fm, tmp_path, alert(56, [attrs]) + alert(77, [attrs]), extra=["--rule", "56"]
    )

    assert code == 0
    assert "alerts: 1" in out


def test_benign_option_marks_extra_labels_as_benign(fm, tmp_path):
    flows = FLOWS.replace("PortScan", "Video")
    code, out, _ = run_cli(fm, tmp_path, "", flows, extra=["--benign", "video"])

    assert code == 0
    assert "flows: 5 (attack 0, benign 5)" in out


def test_missing_files_or_wrong_arg_count_exit_1(fm, tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        fm.main([])
    assert e.value.code == 1
    with pytest.raises(SystemExit) as e:
        fm.main([str(tmp_path / "nope.csv"), str(tmp_path / "flows.csv")])
    assert e.value.code == 1
    with pytest.raises(SystemExit) as e:
        fm.main(["--rule"])
    assert e.value.code == 1


def test_naive_timestamps_are_utc_under_any_host_zone(fm):
    # 05/07/2017 15:56:00 read as UTC is 1499270160; read as CEST local time it
    # would be 1499262960 — the parse must not depend on TZ.
    try:
        for tz in ("UTC", "Europe/Paris"):
            os.environ["TZ"] = tz
            time.tzset()
            assert fm.parse_ts("05/07/2017 15:56:00") == 1499270160.0
    finally:
        os.environ.pop("TZ", None)
        time.tzset()


def test_ts_offset_shifts_only_naive_timestamps(fm):
    # CIC-IDS2017 was captured in Atlantic Daylight Time (UTC-3): --ts-offset 3
    # converts its local CSV times to UTC. Epoch cells are already absolute.
    assert fm.parse_ts("05/07/2017 15:56:00", 3) == 1499270160.0 + 3 * 3600
    assert fm.parse_ts("1499270160", 3) == 1499270160.0
    with pytest.raises(SystemExit) as e:
        fm.main(["a.csv", "b.csv", "--ts-offset", "abc"])
    assert e.value.code == 1


def test_an_ambiguous_day_month_cell_warns(fm, tmp_path):
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,05/07/2017 15:56:00,PortScan\n"  # 5 July or 7 May?
    )
    _, _, err = run_cli(fm, tmp_path, "", flows)

    assert "ambiguous" in err
    assert "05/07/2017 15:56:00" in err


def test_an_unambiguous_day_first_cell_does_not_warn(fm, tmp_path):
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 00:00:00,PortScan\n"  # day > 12: no month-first reading
    )
    _, _, err = run_cli(fm, tmp_path, "", flows)

    assert "ambiguous" not in err


def test_a_day_first_cell_with_hour_le_8_warns_and_is_never_shifted(fm, tmp_path):
    # CIC-IDS2017 writes 12-hour times with no AM/PM marker (Matejek et al., TMLR
    # 03/2025 app. A.3): a cell like 18/11/2025 3:30 can really be 15:30. The tool
    # warns once but never rewrites the value. (Day 18 > 12 keeps the cell
    # unambiguous day/month, so the only warning is the 12-hour one.)
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 3:30,PortScan\n"
    )
    code, _, err = run_cli(fm, tmp_path, "", flows)

    assert code == 0
    assert "hour <= 8" in err
    assert "18/11/2025 3:30" in err
    assert "ambiguous" not in err
    assert fm.parse_ts("18/11/2025 3:30") == 1763436600.0


def test_a_day_first_cell_with_hour_gt_8_does_not_warn_clock12(fm, tmp_path):
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 09:30:00,PortScan\n"
    )
    _, _, err = run_cli(fm, tmp_path, "", flows)

    assert "hour <= 8" not in err


def test_clock12_warning_names_a_parsed_cell_never_an_unparseable_one(fm, tmp_path):
    # #73: 07/13/2017 3:30 has hour <= 8 but fails the day-first parse (month 13),
    # so it is never read and cannot be "read 12 h early". The warning must name
    # the first early-hour cell that did parse.
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,07/13/2017 3:30,PortScan\n"
        "10.0.0.1,40001,10.0.0.2,23,6,18/11/2025 4:15,PortScan\n"
    )
    code, _, err = run_cli(fm, tmp_path, "", flows)

    assert code == 0
    assert fm.parse_ts("07/13/2017 3:30") is None
    clock12_lines = [line for line in err.splitlines() if "hour <= 8" in line]
    assert len(clock12_lines) == 1
    assert "18/11/2025 4:15" in clock12_lines[0]
    assert "07/13/2017 3:30" not in clock12_lines[0]


def test_clock12_warning_is_silent_when_no_early_hour_cell_parses(fm, tmp_path):
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,07/13/2017 3:30,PortScan\n"
    )
    code, _, err = run_cli(fm, tmp_path, "", flows)

    assert code == 0
    assert "hour <= 8" not in err


def test_ts_offset_changes_the_nearest_flow_winner(fm, tmp_path):
    # same 5-tuple twice: PortScan at t0, BENIGN at t0+2h; the alert event lands
    # at t0+1h+1s — nearer the BENIGN row, unless +1 h pushes the PortScan row
    # right onto it.
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 00:00:00,PortScan\n"
        "10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 02:00:00,BENIGN\n"
    )
    t0 = fm.parse_ts("18/11/2025 00:00:00")
    events = {
        "event_1": {
            "timestamp": t0 + 3601,
            "counter": 1,
            "attributes": [
                ["ip.src", "10.0.0.1"],
                ["ip.dst", "10.0.0.2"],
                ["tcp.src_port", 40000],
                ["tcp.dest_port", 22],
            ],
        }
    }
    line = f'10,0,"",{t0 + 4000},56,"detected","attack","demo",{json.dumps(events)}\n'

    code, out, _ = run_cli(fm, tmp_path, line, flows)
    assert code == 0
    assert "TP: 0  FP: 1" in out

    code, out, _ = run_cli(fm, tmp_path, line, flows, extra=["--ts-offset", "1"])
    assert code == 0
    assert "TP: 1  FP: 0" in out


def test_a_timestampless_flow_loses_the_dedup(fm, tmp_path):
    # the unparseable-timestamp row used to win by a fake distance of 0; now the
    # dated BENIGN row is nearer the alert and the attack row stays FN.
    flows = (
        "Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label\n"
        "10.0.0.1,40000,10.0.0.2,22,6,,PortScan\n"
        "10.0.0.1,40000,10.0.0.2,22,6,1700000099,BENIGN\n"
    )
    events = {
        "event_1": {
            "timestamp": 1700000099.0,
            "counter": 1,
            "attributes": [
                ["ip.src", "10.0.0.1"],
                ["ip.dst", "10.0.0.2"],
                ["tcp.src_port", 40000],
                ["tcp.dest_port", 22],
            ],
        }
    }
    line = f'10,0,"",1700000100,56,"detected","attack","demo",{json.dumps(events)}\n'
    code, out, _ = run_cli(fm, tmp_path, line, flows)

    assert code == 0
    assert "TP: 0  FP: 1  FN: 1" in out


def test_a_description_with_a_brace_still_parses(fm, tmp_path):
    events = {
        "event_1": {
            "timestamp": 1700000000.0,
            "counter": 1,
            "attributes": [
                ["ip.src", "10.0.0.1"],
                ["ip.dst", "10.0.0.2"],
                ["tcp.src_port", 40000],
                ["tcp.dest_port", 22],
            ],
        }
    }
    line = f'10,0,"",1700000005,56,"detected","attack","odd {{ brace desc",{json.dumps(events)}\n'
    code, out, _ = run_cli(fm, tmp_path, line)

    assert code == 0
    assert "TP: 1" in out
    assert "unmapped: 0" in out


def test_an_unparseable_alert_line_is_counted_as_unmapped(fm, tmp_path):
    broken = (
        '10,0,"",1700000005,56,"detected","attack","demo",{"event_1":{"timestamp":\n'
    )
    code, out, _ = run_cli(fm, tmp_path, broken)

    assert code == 0
    assert "alerts: 1" in out
    assert "unmapped: 1" in out
    assert "rule 56 ts 1700000005.0: unparseable line" in out
