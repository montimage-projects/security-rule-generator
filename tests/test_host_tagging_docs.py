"""#96: host-tagging rule patterns — the reference doc, the rule pairs, check_tags.py, and the Snort/Suricata limits."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import xml.dom.minidom
from pathlib import Path

import pytest
from helpers import REAL_SKILLS, REPO_ROOT

BUNDLE = REPO_ROOT / "examples" / "2026-12-04-host-tagging"
DOC = REAL_SKILLS / "mmt-rule-generator" / "references" / "host-tagging.md"
SNIPPETS = (
    REPO_ROOT
    / "examples"
    / "2026-12-04-learn-then-detect"
    / "scripts"
    / "check_doc_snippets.py"
)
CHECK_TAGS = BUNDLE / "scripts" / "check_tags.py"
PAIRS = {
    "300.mac_tag_frame_binding": ("300", "301"),
    "302.ip_tag_mirai_scan": ("302", "303"),
}
SURICATA = BUNDLE / "rules-suricata"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def section(text: str, start: str, end: str) -> str:
    assert start in text, f"no {start!r}"
    return text.split(start, 1)[1].split(end, 1)[0]


def properties(rule: str) -> dict[str, xml.dom.minidom.Element]:
    dom = xml.dom.minidom.parse(str(BUNDLE / "mmt-rules" / f"{rule}.xml"))
    return {
        p.getAttribute("property_id"): p for p in dom.getElementsByTagName("property")
    }


# --- the reference doc -------------------------------------------------------------------------------


def test_every_doc_excerpt_is_copied_from_a_tested_rule(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert load("check_doc_snippets", SNIPPETS).main(["--doc", str(DOC)]) == 0
    out = capsys.readouterr().out
    assert out.rstrip().endswith("RESULT PASS")
    for rule in PAIRS:
        assert f"match examples/2026-12-04-host-tagging/mmt-rules/{rule}.xml" in out, (
            f"no excerpt of {rule}"
        )


def test_an_excerpt_that_drifts_from_its_rule_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    drifted = tmp_path / "host-tagging.md"
    drifted.write_text(
        DOC.read_text(encoding="utf-8").replace("TAG_SLOTS 1024", "TAG_SLOTS 1025", 1),
        encoding="utf-8",
    )
    assert load("check_doc_snippets", SNIPPETS).main(["--doc", str(drifted)]) == 2
    out = capsys.readouterr().out
    assert (
        "block is not a verbatim excerpt of examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml"
        in out
    )
    assert "RESULT FAIL (1 excerpt(s))" in out


def test_the_doc_has_both_patterns_expiry_and_bounded_state() -> None:
    text = DOC.read_text(encoding="utf-8")
    for heading in (
        "## Pattern 1: tag by MAC",
        "## Pattern 2: tag by IP",
        "## Honest counts",
        "## Suricata and Snort",
    ):
        assert heading in text
    assert "MMT_SEC_<TOPIC>_TAG_SECS" in section(text, "## Tag lifetime", "\n## ")
    state = section(text, "## Bounded state", "\n## ")
    for name in ("TAG_SLOTS", "TAG_MAX_KEYS", "Lazy expiry", "on_unload()"):
        assert name in state
    assert "rules-mask" in section(text, "## How the engine runs it", "\n## ")


def test_skill_md_step_3_says_when_to_add_host_tagging() -> None:
    skill = (REAL_SKILLS / "mmt-rule-generator" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "references/host-tagging.md` → *When to use one*" in section(
        skill, "## Step 3", "## Step 4"
    )
    assert "references/host-tagging.md" in section(skill, "## Step 5", "## Step 6")
    assert "check_tags.py" in section(skill, "## Step 6", "## Step 7")


# --- the MMT rule pairs ------------------------------------------------------------------------------


@pytest.mark.parametrize("rule", PAIRS)
def test_each_file_holds_its_detector_then_its_tag_property(rule: str) -> None:
    # The tag table is a static of the file's embedded C: both properties must be in one file, the detector
    # first (properties run in file order on a packet), and the tag property needs its own id.
    dom = xml.dom.minidom.parse(str(BUNDLE / "mmt-rules" / f"{rule}.xml"))
    ids = [p.getAttribute("property_id") for p in dom.getElementsByTagName("property")]
    assert ids == list(PAIRS[rule])
    assert len(dom.getElementsByTagName("embedded_functions")) == 1


@pytest.mark.parametrize("rule", PAIRS)
def test_every_property_is_delay_zero_with_the_em_call_in_event_2(rule: str) -> None:
    for prop in properties(rule).values():
        assert prop.getAttribute("delay_max") == "0"
        events = prop.getElementsByTagName("event")
        assert [e.getAttribute("event_id") for e in events] == ["1", "2"]
        assert events[1].getAttribute("boolean_expression").startswith("(#em_")


def test_the_mac_tag_property_names_no_ip_field_so_arp_frames_are_checked() -> None:
    # An event that names ip.* is not evaluated on ARP frames (engine probe 904): the MAC tag must not.
    tag = properties("300.mac_tag_frame_binding")["301"]
    exprs = " ".join(
        e.getAttribute("boolean_expression") for e in tag.getElementsByTagName("event")
    )
    assert "ethernet.src" in exprs and "ethernet.dst" in exprs
    assert not re.search(r"\b(ip|arp|tcp|udp)\.", exprs), exprs


def test_the_detectors_tag_the_attacker_side() -> None:
    mac = (BUNDLE / "mmt-rules" / "300.mac_tag_frame_binding.xml").read_text(
        encoding="utf-8"
    )
    assert "if( src_dev ) em_tag_set( (const unsigned char *) esrc" in mac
    assert "if( dst_dev ) em_tag_set( (const unsigned char *) edst" in mac
    ip = (BUNDLE / "mmt-rules" / "302.ip_tag_mirai_scan.xml").read_text(
        encoding="utf-8"
    )
    assert "em_tag_set( sa, " in ip


def test_no_rule_file_lives_under_references() -> None:
    assert not list((REAL_SKILLS / "mmt-rule-generator" / "references").rglob("*.xml"))


# --- Suricata and Snort ------------------------------------------------------------------------------


def suricata_rules() -> dict[str, list[str]]:
    return {
        f.name: [
            l
            for l in f.read_text(encoding="utf-8").splitlines()
            if l.startswith("alert")
        ]
        for f in sorted(SURICATA.glob("*.rules"))
    }


def test_suricata_detector_sets_an_expiring_host_bit_that_both_tag_rules_check() -> (
    None
):
    rules = suricata_rules()
    (detector,) = rules["1095001.mirai_scan_tag_host.rules"]
    assert "xbits:set,mirai_infected,track ip_src,expire 300;" in detector
    for name, track, sid in (
        ("1095002.mirai_tagged_host_from.rules", "ip_src", "1095002"),
        ("1095003.mirai_tagged_host_to.rules", "ip_dst", "1095003"),
    ):
        tag, helper = rules[name]
        assert (
            f"xbits:isset,mirai_infected,track {track};" in tag and f"sid:{sid};" in tag
        )
        assert "ttl:>0;" in tag
        assert (
            "noalert;" in helper
            and "xbits:set,mirai_infected,track ip_src,expire 300;" in helper
        )
    sids = [
        re.search(r"sid:(\d+);", l).group(1) for lines in rules.values() for l in lines
    ]
    assert len(sids) == len(set(sids)), sids


def test_suricata_skill_documents_xbits_tagging_and_the_mac_limit() -> None:
    syntax = (
        REAL_SKILLS / "suricata-rule-generator" / "references" / "rule-syntax.md"
    ).read_text(encoding="utf-8")
    xbits = section(syntax, "## Host tagging with xbits", "\n## ")
    for term in ("track ip_src", "expire", "host.memcap", "ttl:>0"):
        assert term in xbits
    limits = section(
        (
            REAL_SKILLS / "suricata-rule-generator" / "references" / "feasibility.md"
        ).read_text(encoding="utf-8"),
        "## Known limits",
        "\n## ",
    )
    assert "**cannot be tagged**" in limits


def test_snort_skill_says_host_tagging_is_not_expressible() -> None:
    limits = section(
        (
            REAL_SKILLS / "snort-rule-generator" / "references" / "feasibility.md"
        ).read_text(encoding="utf-8"),
        "## Known limits",
        "\n## ",
    )
    assert "not expressible in a Snort rule" in limits
    assert "flowbits" in limits and "tag:host_src" in limits
    step4 = section(
        (REAL_SKILLS / "snort-rule-generator" / "SKILL.md").read_text(encoding="utf-8"),
        "## Step 4",
        "## Step 5",
    )
    assert "host tagging is not expressible in a Snort rule" in step4


# --- check_tags.py -----------------------------------------------------------------------------------
# Frames: (number, time, eth.src, eth.dst, ip.src, ip.dst, arp opcode). Host H tagged by the detection at
# frame 2; B is a bystander talking to V.
H, V, B = "02:00:00:00:00:30", "02:00:00:00:00:10", "02:00:00:00:00:40"
FRAMES = [
    (1, 0.0, B, V, "", "", ""),
    (2, 1.0, H, V, "", "", ""),  # detection
    (3, 2.0, H, V, "", "", "2"),  # ARP from H: tagged
    (4, 2.5, B, V, "", "", ""),  # bystander: untagged
    (5, 3.0, V, H, "", "", ""),  # to H: tagged
    (
        6,
        9.0,
        H,
        V,
        "",
        "",
        "",
    ),  # 8 s after the detection: tagged with ttl 10, not with ttl 5
]


def run_check(
    tmp_path: Path,
    alerts: dict[str, list[int]],
    *args: str,
    eve: bool = False,
    rows=FRAMES,
) -> tuple[int, str]:
    frames = tmp_path / "frames.tsv"
    frames.write_text(
        "".join("\t".join(str(c) for c in f) + "\n" for f in rows), encoding="utf-8"
    )
    if eve:
        src = tmp_path / "eve.json"
        src.write_text(
            "".join(
                json.dumps(
                    {
                        "event_type": "alert",
                        "pcap_cnt": n,
                        "alert": {"signature_id": int(rid)},
                    }
                )
                + "\n"
                for rid, nums in alerts.items()
                for n in nums
            ),
            encoding="utf-8",
        )
        where = ["--eve", str(src)]
    else:
        out = tmp_path / "out"
        out.mkdir(exist_ok=True)
        lines = [
            f'10,0,"",1,{rid},"detected","attack","d",'
            + json.dumps({"event_1": {"counter": n}, "event_2": {"counter": n}})
            for rid, nums in alerts.items()
            for n in nums
        ]
        (out / "mmt-security-1.csv").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        where = ["--alerts", str(out)]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = load("check_tags", CHECK_TAGS).main(
            [
                "--frames",
                str(frames),
                *where,
                "--detector",
                "300",
                "--tag",
                "301",
                "--key",
                "mac",
                "--host",
                H,
                "--bystander",
                B,
                *args,
            ]
        )
    return rc, buf.getvalue()


def test_check_tags_passes_when_the_tag_covers_exactly_the_hosts_later_frames(
    tmp_path: Path,
) -> None:
    rc, out = run_check(
        tmp_path, {"300": [2], "301": [3, 5, 6]}, "--ttl", "10", "--expect-detections"
    )
    assert rc == 0, out
    assert "tag alerts on ARP frames 1" in out
    assert "3 expected, 0 missing, 0 extra" in out


def test_check_tags_fails_a_tagged_bystander_frame(tmp_path: Path) -> None:
    rc, out = run_check(
        tmp_path,
        {"300": [2], "301": [3, 4, 5, 6]},
        "--ttl",
        "10",
        "--expect-detections",
    )
    assert rc == 2
    assert f"FAIL bystander {B}: 1 of those frame(s) tagged" in out
    assert f"FAIL every tag alert touches {H} (frames [4])" in out


def test_check_tags_fails_a_tag_alert_on_the_detecting_frame(tmp_path: Path) -> None:
    rc, out = run_check(
        tmp_path,
        {"300": [2], "301": [2, 3, 5, 6]},
        "--ttl",
        "10",
        "--expect-detections",
    )
    assert rc == 2
    assert "FAIL no frame carries both alerts (frames [2])" in out


def test_check_tags_fails_a_tag_past_its_expiry_and_a_missing_one(
    tmp_path: Path,
) -> None:
    rc, out = run_check(
        tmp_path, {"300": [2], "301": [3, 5, 6]}, "--ttl", "5", "--expect-detections"
    )
    assert rc == 2
    assert "2 expected, 0 missing, 1 extra [6]" in out
    rc, out = run_check(
        tmp_path, {"300": [2], "301": [3]}, "--ttl", "5", "--expect-detections"
    )
    assert rc == 2
    assert "2 expected, 1 missing [5], 0 extra" in out


def test_check_tags_needs_a_detection_on_an_attack_trace_and_no_tag_without_one(
    tmp_path: Path,
) -> None:
    rc, out = run_check(tmp_path, {"301": []}, "--ttl", "10", "--expect-detections")
    assert rc == 2 and "FAIL the trace has a detecting frame (rule 300)" in out
    rc, out = run_check(tmp_path, {"301": [3]}, "--ttl", "10")
    assert rc == 2 and "FAIL no detection, so no tag alert: 1 tag alert(s)" in out
    rc, out = run_check(tmp_path, {}, "--ttl", "10")
    assert rc == 0 and "PASS no detection, so no tag alert: 0 tag alert(s)" in out


def test_check_tags_suricata_reports_misses_and_detecting_frames_but_fails_extra_tags(
    tmp_path: Path,
) -> None:
    rc, out = run_check(
        tmp_path,
        {"300": [2], "301": [2, 3]},
        "--ttl",
        "10",
        "--expect-detections",
        eve=True,
    )
    assert rc == 0, out
    assert (
        "INFO frames carrying both alerts (Suricata may fire the tag on a detecting frame): 1"
        in out
    )
    assert "INFO missed tag frames (Suricata, varies per run): 2 [5, 6]" in out
    rc, out = run_check(
        tmp_path,
        {"300": [2], "301": [3, 6]},
        "--ttl",
        "5",
        "--expect-detections",
        eve=True,
    )
    assert rc == 2
    assert "1 extra [6]" in out


def test_check_tags_fails_a_tag_rule_that_fires_only_on_detecting_frames(
    tmp_path: Path,
) -> None:
    # Suricata's tag rule may also fire on a detecting frame; that alone is no tagged traffic.
    rc, out = run_check(
        tmp_path,
        {"300": [2], "301": [2]},
        "--ttl",
        "10",
        "--expect-detections",
        eve=True,
    )
    assert rc == 2
    assert (
        "FAIL tagged traffic follows the detection: 0 tag alert(s) on non-detecting frames after it"
        in out
    )


def test_check_tags_rejects_input_that_is_not_an_alert_file(tmp_path: Path) -> None:
    frames = tmp_path / "frames.tsv"
    frames.write_text("1\t0.0\ta\tb\t\t\t\n", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    (out / "x.csv").write_text("not an alert\n", encoding="utf-8")
    assert (
        load("check_tags", CHECK_TAGS).main(
            [
                "--frames",
                str(frames),
                "--alerts",
                str(out),
                "--detector",
                "1",
                "--tag",
                "2",
                "--key",
                "ip",
                "--host",
                "x",
                "--ttl",
                "1",
            ]
        )
        == 1
    )
