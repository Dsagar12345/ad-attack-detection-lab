"""Runs the five rules, exactly as Splunk has them, on recorded attacks.

Every rule is tried on every recording. It has to fire on its own attack, name the right
address and account, and stay quiet on all the others. README.md says how to run this.
"""
import gzip
import json
import os
import pathlib
import sys
import time
import urllib.parse

import pytest

ROOT = pathlib.Path(__file__).parent.parent
os.environ.setdefault("SPLUNK_ADDRESS", "https://127.0.0.1:8089")
if "SPLUNK_PASSWORD" not in os.environ:
    settings = dict(line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line)
    os.environ["SPLUNK_PASSWORD"] = settings["SPLUNK_PASSWORD"]
sys.path.insert(0, str(ROOT / "office"))
import splunk  # noqa: E402

RULES = ["Password spraying", "AS-REP roasting", "Kerberoasting", "DCSync", "New domain admin"]
RECORDINGS = json.loads((ROOT / "tests" / "recordings.json").read_text(encoding="utf-8"))
EVENTS = {name: gzip.decompress((ROOT / "tests" / "recordings" / f"{name}.xml.gz").read_bytes()) for name in RECORDINGS}

# The last attack once more, with a name that means something in an alert's JSON.
TRICKY = "a new admin with a tricky name"
EVENTS[TRICKY] = EVENTS["this-lab/5-new-domain-admin"].replace(b"CN=it.helpdesk2,", rb'CN=Desk\, \"IT\" \\,')
INDEXES = {name: f"test_{number}" for number, name in enumerate(EVENTS)}


def counts():
    return {row["index"]: int(row["count"]) for row in splunk.search("| tstats count where index=test_* by index")}


@pytest.fixture(scope="session", autouse=True)
def recordings():
    """Gives every recording an index of its own, and removes them afterwards."""
    existing = {row["title"] for row in splunk.search("| rest /services/data/indexes | search title=test_* | table title")}
    for index in existing:
        splunk.call(f"/services/data/indexes/{index}", method="DELETE")
    for name, index in INDEXES.items():
        splunk.call("/services/data/indexes", {"name": index})
        splunk.call("/services/receivers/simple", body=EVENTS[name], index=index, sourcetype="XmlWinEventLog", host="recording")

    # The other networks have domain controllers of their own.
    controllers = {(c["account"], c["address"]) for r in RECORDINGS.values() for c in r.get("domain_controllers", [])}
    rows = " ".join(f'| append [| makeresults | eval account="{account}", address="{address}"]' for account, address in controllers)
    splunk.search(f"| makeresults count=0 {rows} | table account address | outputlookup create_context=user test_domain_controllers.csv")

    expected = {INDEXES[name]: recording["events"] for name, recording in RECORDINGS.items()}
    expected[INDEXES[TRICKY]] = RECORDINGS["this-lab/5-new-domain-admin"]["events"]
    deadline = time.time() + 60
    while counts() != expected and time.time() < deadline:
        time.sleep(1)
    assert counts() == expected, "Splunk did not split the recordings into the right number of events"

    yield
    for index in INDEXES.values():
        splunk.call(f"/services/data/indexes/{index}", method="DELETE")


@pytest.fixture(scope="session")
def rules():
    """The text of every rule, read from Splunk."""
    path = "/servicesNS/nobody/ad_attack_detection/saved/searches/"
    return {rule: json.loads(splunk.call(path + urllib.parse.quote(rule), output_mode="json"))["entry"][0]["content"]["search"] for rule in RULES}


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize("name", RECORDINGS)
def test_rule(rules, name, rule):
    # The rule stays the same, but reads the recording instead of the live logs.
    text = rules[rule].replace("`windows_security`", f"index={INDEXES[name]} sourcetype=XmlWinEventLog")
    if "domain_controllers" in RECORDINGS[name]:
        text = text.replace("lookup domain_controllers ", "lookup test_domain_controllers.csv ")
    found = splunk.search(text)
    expected = RECORDINGS[name]["alerts"].get(rule, [])
    assert len(found) == len(expected), found
    for row, alert in zip(found, expected):
        assert {key: row.get(key) for key in alert} == alert


def test_tricky_name(rules):
    """An attacker can choose the name of an account, so no name may break an alert."""
    row, = splunk.search(rules["New domain admin"].replace("`windows_security`", f"index={INDEXES[TRICKY]} sourcetype=XmlWinEventLog"))
    alert = json.loads(row["alert"])
    assert alert["src"] == "10.10.10.30"
    assert alert["detail"] == 'Desk, "IT" \\ was added to Domain Admins, right after the account was created.'
