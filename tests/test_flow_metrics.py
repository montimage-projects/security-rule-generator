"""#71 AC7: flow_metrics.py scores a run's alerts at flow level against a labelled CSV."""

from __future__ import annotations

import importlib.util
import io
import json
from contextlib import redirect_stdout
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
        f"event_{i + 1}": {"timestamp": 1700000000.0 + i, "counter": i + 1, "attributes": attrs}
        for i, attrs in enumerate(attrs_list)
    }
    return f'10,0,"",{ts},{prop},"detected","attack","demo",{json.dumps(events)}\n'


def run_cli(module, tmp_path: Path, alerts: str, flows: str = FLOWS, extra: list[str] | None = None):
    a = tmp_path / "alerts.csv"
    f = tmp_path / "flows.csv"
    a.write_text(alerts, encoding="utf-8")
    f.write_text(flows, encoding="utf-8")
    out = io.StringIO()
    with redirect_stdout(out):
        code = module.main([str(a), str(f)] + list(extra or []))
    return code, out.getvalue()


@pytest.fixture
def fm():
    return load_module()


def test_single_packet_alert_marks_one_attack_flow(fm, tmp_path):
    attrs = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.src_port", 40000], ["tcp.dest_port", 22]]
    code, out = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "flows: 5 (attack 3, benign 2)" in out
    assert "TP: 1  FP: 0  FN: 2  TN: 2" in out
    assert "precision: 1.000  recall: 0.333" in out
    assert "unmapped: 0" in out


def test_alerts_match_flows_in_both_directions(fm, tmp_path):
    # the alert fires on the server's reply direction of the labelled flow
    attrs = [["ip.src", "10.0.0.2"], ["ip.dst", "10.0.0.1"], ["tcp.src_port", 22], ["tcp.dest_port", 40000]]
    code, out = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "TP: 1  FP: 0" in out


def test_a_chain_alert_covers_every_flow_its_events_hit(fm, tmp_path):
    e1 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 22]]
    e2 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 23]]
    e3 = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.dest_port", 25]]
    code, out = run_cli(fm, tmp_path, alert(903, [e1, e2, e3]))

    assert code == 0
    assert "TP: 3  FP: 0  FN: 0" in out
    assert "recall: 1.000" in out


def test_an_alert_on_a_benign_flow_is_a_false_positive(fm, tmp_path):
    attrs = [["ip.src", "10.0.0.5"], ["ip.dst", "10.0.0.9"], ["tcp.src_port", 80], ["tcp.dest_port", 51000]]
    code, out = run_cli(fm, tmp_path, alert(56, [attrs]))

    assert code == 0
    assert "TP: 0  FP: 1  FN: 3  TN: 1" in out
    assert "precision: 0.000" in out
    assert "false alerts (FP):" in out and "BENIGN" in out


def test_an_unmappable_alert_is_counted_separately(fm, tmp_path):
    no_ips = alert(56, [[["http.method", "POST"], ["http.uri", "/x"]]])
    no_flow = alert(56, [[["ip.src", "192.168.9.9"], ["ip.dst", "192.168.9.10"], ["tcp.dest_port", 1]]])
    code, out = run_cli(fm, tmp_path, no_ips + no_flow)

    assert code == 0
    assert "unmapped: 2" in out
    assert "no ip.src/ip.dst attribute" in out
    assert "no matching flow" in out
    assert "TP: 0  FP: 0  FN: 3  TN: 2" in out


def test_only_ips_matches_the_flows_of_the_pair(fm, tmp_path):
    attrs = [["ip.src", "10.0.0.9"], ["ip.dst", "10.0.0.5"]]
    code, out = run_cli(fm, tmp_path, alert(56, [attrs]))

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
            "attributes": [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.src_port", 40000], ["tcp.dest_port", 22]],
        }
    }
    line = f'10,0,"",1700000110,56,"detected","attack","demo",{json.dumps(events)}\n'
    code, out = run_cli(fm, tmp_path, line, flows)

    assert code == 0
    assert "TP: 1  FP: 0  FN: 0  TN: 1" in out


def test_the_rule_option_filters_to_one_property_id(fm, tmp_path):
    attrs = [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"], ["tcp.src_port", 40000], ["tcp.dest_port", 22]]
    code, out = run_cli(fm, tmp_path, alert(56, [attrs]) + alert(77, [attrs]), extra=["--rule", "56"])

    assert code == 0
    assert "alerts: 1" in out


def test_benign_option_marks_extra_labels_as_benign(fm, tmp_path):
    flows = FLOWS.replace("PortScan", "Video")
    code, out = run_cli(fm, tmp_path, "", flows, extra=["--benign", "video"])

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
