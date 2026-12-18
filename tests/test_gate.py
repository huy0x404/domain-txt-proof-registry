from pathlib import Path
import json
import re
import pytest
from gltest.direct import VMContext, create_address, deploy_contract

SRC = Path(__file__).resolve().parents[1] / "contracts" / "domain_txt_proof.py"
OWNER = create_address("dns-owner")
OTHER = create_address("dns-other")
TOKEN = "v=spf1 -all"
RECORDS = ["_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9", "v=spf1 -all"]


def dump(v) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def fixture(records=None, domain="example.com"):
    records = list(RECORDS if records is None else records)
    google = {
        "Status": 0,
        "Question": [{"name": domain + ".", "type": 16}],
        "Answer": [{"name": domain + ".", "type": 16, "TTL": 300, "data": r} for r in records],
        "Comment": "response from resolver",
    }
    adguard = {
        "Question": [{"name": domain + ".", "type": 16}],
        "Answer": [{"name": domain + ".", "data": '"' + r + '"', "TTL": 300, "type": 16, "class": 1} for r in reversed(records)],
        "Extra": None,
        "Status": 0,
    }
    return google, adguard


def urls(domain="example.com"):
    return (
        f"https://dns.google/resolve?name={domain}&type=TXT",
        f"https://dns.adguard.com/resolve?name={domain}&type=TXT",
    )


def feed(vm, google, adguard, domain="example.com", google_status=200):
    vm.clear_mocks()
    g_url, a_url = urls(domain)
    vm.mock_web("^" + re.escape(g_url) + "$", {"status": google_status, "body": dump(google)})
    vm.mock_web("^" + re.escape(a_url) + "$", {"status": 200, "body": dump(adguard)})


@pytest.fixture
def node():
    vm = VMContext()
    vm.check_pickling = True
    with vm.activate(), vm.prank(OWNER):
        yield vm, deploy_contract(SRC, vm, "example.com", TOKEN)


def test_happy_path_activates_and_validator_agrees(node):
    vm, c = node
    feed(vm, *fixture())
    first = c.refresh()
    decision = json.loads(first)["decision"]
    assert decision["admitted"] is True and decision["reason"] == ""
    assert decision["sources"]["google"] == decision["sources"]["adguard"]
    assert decision["sources"]["google"]["present"] is True
    assert decision["sources"]["google"]["count"] == 1
    assert decision["sources"]["google"]["records"] == sorted(RECORDS)
    assert c.current() == first
    assert c.proof(1) == first
    assert vm.run_validator() is True


def test_token_absent_in_one_source_is_auditable(node):
    vm, c = node
    google, adguard = fixture()
    google["Answer"] = [r for r in google["Answer"] if r["data"] != TOKEN]
    feed(vm, google, adguard)
    decision = json.loads(c.refresh())["decision"]
    assert decision["admitted"] is False and decision["reason"] == "sources_disagree"
    assert decision["sources"]["google"]["present"] is False
    assert decision["sources"]["adguard"]["present"] is True
    assert c.current() == "" and c.proof(1)
    assert vm.run_validator() is True


def test_token_absent_in_both_is_auditable(node):
    vm, c = node
    feed(vm, *fixture(records=["v=spf1 +all", "unrelated"]))
    decision = json.loads(c.refresh())["decision"]
    assert decision["admitted"] is False and decision["reason"] == "token_absent"
    assert decision["sources"]["google"]["count"] == 0
    assert c.current() == ""
    assert vm.run_validator() is True


def test_validator_ignores_quoting_order_ttl_and_extra_fields(node):
    vm, c = node
    feed(vm, *fixture())
    first = json.loads(c.refresh())["decision"]
    google, adguard = fixture()
    for row in google["Answer"]:
        row["TTL"] = 999
        row["class"] = 1
    google["irrelevant"] = {"x": 1}
    google["Answer"].reverse()
    adguard["Answer"].reverse()
    adguard["Extra"] = ["noise"]
    feed(vm, google, adguard)
    assert vm.run_validator(leader_result=dump(first)) is True


@pytest.mark.parametrize("mutation", [
    ("admitted", False),
    ("reason", "token_absent"),
    ("token", "other"),
    ("domain", "other.example"),
])
def test_validator_rejects_changed_top_level_fields(node, mutation):
    vm, c = node
    feed(vm, *fixture())
    first = json.loads(c.refresh())["decision"]
    bad = json.loads(dump(first))
    bad[mutation[0]] = mutation[1]
    assert vm.run_validator(leader_result=dump(bad)) is False


def test_validator_rejects_changed_source_facts(node):
    vm, c = node
    feed(vm, *fixture())
    first = json.loads(c.refresh())["decision"]
    for source in ("google", "adguard"):
        for field, value in [("present", False), ("count", 99), ("records", ["fake"])]:
            bad = json.loads(dump(first))
            bad["sources"][source][field] = value
            assert vm.run_validator(leader_result=dump(bad)) is False


def test_validator_rejects_tampered_live_records(node):
    vm, c = node
    feed(vm, *fixture())
    c.refresh()
    google, adguard = fixture(records=["v=spf1 -all", "changed-record"])
    feed(vm, google, adguard)
    assert vm.run_validator() is False


@pytest.mark.parametrize("bad", [
    "google_500", "bad_json", "duplicate_key", "status_servfail", "too_many",
    "oversized", "quoted_inner", "no_answer", "google_type",
])
def test_bad_source_reverts_without_receipt(node, bad):
    vm, c = node
    google, adguard = fixture()
    feed(vm, google, adguard)
    if bad == "status_servfail":
        google["Status"] = 2
    if bad == "too_many":
        google["Answer"] = [dict(r) for r in google["Answer"] for _ in range(60)]
    if bad == "oversized":
        google["noise"] = "x" * 262_145
    if bad == "quoted_inner":
        google["Answer"][0]["data"] = '"bad"inner"'
    if bad == "no_answer":
        del google["Answer"]
    if bad == "google_type":
        google["Answer"][0]["type"] = "16"
    body = dump(google)
    if bad == "bad_json":
        body = "{not json"
    if bad == "duplicate_key":
        body = dump(google)[:-1] + ',"Status":2}'
    g_url = urls()[0]
    vm.clear_mocks()
    vm.mock_web("^" + re.escape(g_url) + "$", {"status": 500 if bad == "google_500" else 200, "body": b"fail" if bad == "google_500" else body})
    vm.mock_web("^" + re.escape(urls()[1]) + "$", {"status": 200, "body": dump(adguard)})
    with vm.expect_revert():
        c.refresh()
    assert c.current() == "" and c.proof(1) == ""


def test_owner_only_and_monotonic_receipts(node):
    vm, c = node
    with vm.prank(OTHER), vm.expect_revert("Only the owner"):
        c.refresh()
    feed(vm, *fixture())
    first = c.refresh()
    second = c.refresh()
    assert first != second and json.loads(second)["number"] == 2
    assert c.current() == second and c.proof(1) == first


def test_empty_deploy_args_use_default_policy():
    vm = VMContext()
    vm.check_pickling = True
    owner = create_address("dns-default-owner")
    with vm.activate(), vm.prank(owner):
        c = deploy_contract(SRC, vm, "", "")
        policy = json.loads(c.policy())
        assert policy["domain"] == "example.com" and policy["token"] == TOKEN
        feed(vm, *fixture())
        assert json.loads(c.refresh())["decision"]["admitted"] is True


def test_no_deploy_args_use_default_policy():
    vm = VMContext()
    vm.check_pickling = True
    owner = create_address("dns-noargs-owner")
    with vm.activate(), vm.prank(owner):
        c = deploy_contract(SRC, vm)
        assert json.loads(c.policy())["domain"] == "example.com"
        feed(vm, *fixture())
        assert json.loads(c.refresh())["decision"]["admitted"] is True


def test_custom_domain_and_token():
    vm = VMContext()
    vm.check_pickling = True
    owner = create_address("dns-custom-owner")
    with vm.activate(), vm.prank(owner):
        c = deploy_contract(SRC, vm, "sub.example.org", "proof-token-123")
        google, adguard = fixture(records=["unrelated", "proof-token-123"], domain="sub.example.org")
        feed(vm, google, adguard, domain="sub.example.org")
        decision = json.loads(c.refresh())["decision"]
        assert decision["admitted"] is True and decision["domain"] == "sub.example.org"
        assert vm.run_validator() is True


def test_deployment_policy_is_immutable(node):
    vm, c = node
    policy = json.loads(c.policy())
    assert policy["domain"] == "example.com" and policy["token"] == TOKEN
    assert policy["owner"].lower() == "0x" + bytes(OWNER).hex()
