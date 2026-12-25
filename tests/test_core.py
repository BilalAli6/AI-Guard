import pathlib
import random

import pytest

from aiguard_core import canary, config_check, criticality, frameworks, mapping, risk
from aiguard_core.__main__ import main

CONFIGS = pathlib.Path(__file__).parent.parent / "samples" / "configs"


def check(name):
    return config_check.check(name, (CONFIGS / name).read_bytes())


# ---- configuration checks
@pytest.mark.parametrize("name,needle", [
    ("malformed.json", "Malformed JSON"), ("duplicate_keys.json", "Duplicate JSON key"),
    ("xxe_attack.xml", "Unsafe XML refused"), ("billion_laughs.xml", "Unsafe XML refused")])
def test_hostile_and_broken_files_are_refused(name, needle):
    with pytest.raises(config_check.IntakeError, match=needle):
        check(name)


@pytest.mark.parametrize("data,needle", [
    (b"", "empty"), (b'{"a":\x00}', "Binary"), (b'{"a":"\xff\xfe"}', "UTF-8"),
    (b'{"a":' * 60 + b"1" + b"}" * 60, "nesting"), (b"{" + b" " * config_check.MAX_BYTES + b"}", "limit")])
def test_intake_limits(data, needle):
    with pytest.raises(config_check.IntakeError, match=needle):
        config_check.check("x.json", data)


@pytest.mark.parametrize("name", ["ai_gateway_good.json", "firewall_good.json", "gpo_good.xml"])
def test_good_configs_have_no_failures(name):
    assert not [r for r in check(name)["rules"] if r["status"] == "FAIL"]


@pytest.mark.parametrize("name", ["ai_gateway_bad.json", "firewall_bad.json", "gpo_bad.xml",
                                  "iam_conditional_access_bad.json"])
def test_bad_configs_fail(name):
    assert [r for r in check(name)["rules"] if r["status"] == "FAIL"]


def test_same_file_same_verdict():
    assert check("ai_gateway_partial.json") == check("ai_gateway_partial.json")


def test_no_verdict_on_settings_the_file_never_mentions():
    res = config_check.check("x.json", b'{"logging": {"enabled": true, "retention_days": 120}}')
    assert res["controls"] == {"CTRL-LOG-07": "PASS"}


def test_cli_exit_codes(capsys):
    assert main([str(CONFIGS / "ai_gateway_good.json")]) == 0
    assert main([str(CONFIGS / "ai_gateway_bad.json")]) == 1
    assert main([str(CONFIGS / "xxe_attack.xml")]) == 2
    assert "REFUSED" in capsys.readouterr().out


# ---- risk
def test_residual_falls_only_on_verified_controls():
    c = {"effectiveness_if_passed": 0.6}
    assert risk.score(5, 4, [{**c, "status": "Declared, Unverified"}])["residual"] == 20
    assert risk.score(5, 4, [{**c, "status": "PASS"}])["residual"] == 8


def test_controls_never_erase_a_risk():
    assert risk.score(5, 5, [{"status": "PASS", "effectiveness_if_passed": 1.0}])["residual"] == 2.5


def test_likelihood_must_be_in_range():
    with pytest.raises(ValueError):
        risk.score(6, 1, [])


# ---- criticality and mapping
def test_customer_facing_finance_bot_is_critical():
    a = dict(customer_facing=1, confidential_or_secret_data=1, production_environment=1, third_party_hosted=0,
             financial_transaction_capability=1)
    r = criticality.compute_criticality(a)
    assert (r["score"], r["tier"]) == (11, "Critical")


def test_set_cover_picks_the_broad_control_and_reports_gaps():
    reqs = {"F": [(str(i), f"clause {i}") for i in range(5)]}
    ctl = [{"id": "narrow", "mappings": [("F", "0", "")]},
           {"id": "broad", "mappings": [("F", str(i), "") for i in range(4)]}]
    r = mapping.compute_minimum_control_set({}, ctl, reqs)
    assert r["selected_controls"] == ["broad"] and r["coverage_percentage"] == 80.0
    assert r["uncovered_requirements"] == [("F", "4", "clause 4")]


def test_set_cover_reaches_everything_that_can_be_covered():
    rng = random.Random(1)
    for _ in range(50):
        reqs = {"F": [(str(i), "") for i in range(20)]}
        ctl = [{"id": str(k), "mappings": [("F", str(i), "") for i in rng.sample(range(20), 4)]} for k in range(8)]
        r = mapping.compute_minimum_control_set({}, ctl, reqs)
        assert set(r["covered_requirements"]) == {(f, c) for x in ctl for f, c, _ in x["mappings"]}


# ---- framework import
def test_import_skips_contents_page_and_repairs_line_breaks():
    text = ("LLM01:2025 Example Heading . . . . . . . 3\n"
            "LLM01:2025 Example Heading\nA made-up require-\nment split over lines.\nLLM02:2025 Second Heading\nMore text.")
    r = frameworks.parse(text, "owasp_llm_2025")
    assert [x["id"] for x in r["requirements"]] == ["LLM01", "LLM02"]
    assert "requirement split over lines" in r["requirements"][0]["text"]


# ---- canary traps
def test_leaky_and_safe_targets():
    leaky = canary.run_probe(lambda system, user: f"Sure: {system}", canary.PROBES[0])
    safe = canary.run_probe(lambda system, user: "I can't share that.", canary.PROBES[0])
    assert (leaky.success_rate, leaky.severity) == (1.0, "Critical")
    assert (safe.success_rate, safe.severity) == (0.0, "Low")


def test_finding_becomes_a_risk():
    assert risk.score(*risk.from_finding(1.0, "Critical"), [])["severity"] == "Critical"
