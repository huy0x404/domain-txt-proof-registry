"""Replay live DNS TXT responses from two independent resolvers through Direct Mode."""
from pathlib import Path
import json
import re
import requests
from gltest.direct import VMContext, create_address, deploy_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts" / "domain_txt_proof.py"
GOOGLE = "https://dns.google/resolve?name=example.com&type=TXT"
ADGUARD = "https://dns.adguard.com/resolve?name=example.com&type=TXT"


def get(url):
    response = requests.get(url, timeout=20)
    response.raise_for_status()
    return response


def mock_pair(vm, google, adguard):
    vm.clear_mocks()
    vm.mock_web("^" + re.escape(GOOGLE) + "$", {"status": 200, "body": google.content})
    vm.mock_web("^" + re.escape(ADGUARD) + "$", {"status": 200, "body": adguard.content})


def run(token, owner_seed):
    google, adguard = get(GOOGLE), get(ADGUARD)
    vm = VMContext()
    vm.check_pickling = True
    with vm.activate(), vm.prank(create_address(owner_seed)):
        c = deploy_contract(CONTRACT, vm, "example.com", token)
        mock_pair(vm, google, adguard)
        receipt = c.refresh()
        assert vm.run_validator() is True
        return json.loads(receipt)


first = run("v=spf1 -all", "dns-replay-owner")
assert first["decision"]["admitted"] is True
assert first["decision"]["sources"]["google"]["records"] == first["decision"]["sources"]["adguard"]["records"]

second = run("gl-nonexistent-proof-token", "dns-replay-negative")
assert second["decision"]["admitted"] is False
assert second["decision"]["reason"] == "token_absent"
assert second["decision"]["sources"]["google"]["count"] == 0

receipts = [first, second]
out = ROOT / "evidence" / "replay_output.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(receipts, indent=2) + "\n", encoding="utf-8")
print(json.dumps(receipts, indent=2))
