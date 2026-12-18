# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }
"""Two-source DNS TXT proof registry with normalized validator equivalence."""
import json
import re
import genlayer as gl
from genlayer import Address, u256
from genlayer.storage import TreeMap

MAX_INDEX = 262_144
MAX_ANSWERS = 100
MAX_TXT = 200
DOMAIN = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}"
DEFAULT_DOMAIN = "example.com"
DEFAULT_TOKEN = "v=spf1 -all"
FIELDS = ["domain", "token", "sources", "admitted", "reason"]
SOURCE_FIELDS = ["present", "count", "records"]


def dump(v) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result


def read_json(url: str) -> dict:
    result = gl.nondet.web.get(url)
    data = result.body
    if result.status != 200 or not isinstance(data, bytes) or len(data) > MAX_INDEX:
        raise ValueError("DNS source unavailable, non-200, or oversized")
    doc = json.loads(data, object_pairs_hook=unique)
    if not isinstance(doc, dict):
        raise ValueError("Invalid DNS response")
    return doc


def normalize_txt(value: str) -> str:
    # Google returns bare TXT strings; AdGuard returns quoted strings.
    text = value
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    if not 1 <= len(text) <= MAX_TXT or '"' in text:
        raise ValueError("Malformed TXT value")
    return text


def txt_records(doc: dict) -> list:
    if doc.get("Status") != 0:
        raise ValueError("DNS response is not NOERROR")
    answers = doc.get("Answer")
    if not isinstance(answers, list) or len(answers) > MAX_ANSWERS:
        raise ValueError("Invalid or oversized answer section")
    records = []
    for row in answers:
        if not isinstance(row, dict) or not isinstance(row.get("type"), int):
            raise ValueError("Invalid DNS answer record")
        if row["type"] != 16:
            continue
        if not isinstance(row.get("data"), str):
            raise ValueError("Invalid TXT data")
        records.append(normalize_txt(row["data"]))
    return sorted(records)


def source_urls(domain: str):
    return [
        ("google", f"https://dns.google/resolve?name={domain}&type=TXT"),
        ("adguard", f"https://dns.adguard.com/resolve?name={domain}&type=TXT"),
    ]


def observe(domain: str, token: str) -> str:
    sources = {}
    for name, url in source_urls(domain):
        records = txt_records(read_json(url))
        sources[name] = {
            "present": token in records,
            "count": records.count(token),
            "records": records,
        }
    google, adguard = sources["google"]["present"], sources["adguard"]["present"]
    admitted = google and adguard
    if admitted:
        reason = ""
    elif google != adguard:
        reason = "sources_disagree"
    else:
        reason = "token_absent"
    return dump({"domain": domain, "token": token, "sources": sources, "admitted": admitted, "reason": reason})


def equivalent(expected: str, proposed: str) -> bool:
    # Raw payload differences (quote style, TTL, key order, extra fields,
    # record order) are erased by normalization. Material differences in the
    # canonical verdict are rejected.
    try:
        a, b = json.loads(expected), json.loads(proposed)
    except Exception:
        return False
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    if sorted(a.keys()) != sorted(FIELDS) or sorted(b.keys()) != sorted(FIELDS):
        return False
    for key in FIELDS:
        if key == "sources":
            continue
        if a[key] != b[key]:
            return False
    sa, sb = a["sources"], b["sources"]
    if not isinstance(sa, dict) or not isinstance(sb, dict):
        return False
    if sorted(sa.keys()) != ["adguard", "google"] or sorted(sb.keys()) != sorted(sa.keys()):
        return False
    for name in sa:
        x, y = sa[name], sb[name]
        if not isinstance(x, dict) or not isinstance(y, dict):
            return False
        if sorted(x.keys()) != sorted(SOURCE_FIELDS) or sorted(y.keys()) != sorted(SOURCE_FIELDS):
            return False
        for key in SOURCE_FIELDS:
            if x[key] != y[key]:
                return False
    return True


class DomainTxtProofRegistry(gl.contract.Contract):
    owner: Address
    domain: str
    token: str
    active_receipt: str
    attempts: u256
    proofs: TreeMap[u256, str]

    def __init__(self, domain: str = DEFAULT_DOMAIN, token: str = DEFAULT_TOKEN):
        # Empty deployment arguments select the documented example policy.
        if domain == "":
            domain = DEFAULT_DOMAIN
        if token == "":
            token = DEFAULT_TOKEN
        if len(domain) > 253 or not re.fullmatch(DOMAIN, domain):
            raise ValueError("Use a canonical lowercase domain name")
        if not 1 <= len(token) <= MAX_TXT or '"' in token:
            raise ValueError("Use a bounded TXT token without quotes")
        self.owner = gl.message.sender_address
        self.domain = domain
        self.token = token
        self.active_receipt = ""
        self.attempts = u256(0)

    @gl.public.view
    def policy(self) -> str:
        return dump({"domain": self.domain, "token": self.token, "owner": str(self.owner)})

    @gl.public.view
    def current(self) -> str:
        return self.active_receipt

    @gl.public.view
    def proof(self, number: u256) -> str:
        return self.proofs.get(number, "")

    @gl.public.write
    def refresh(self) -> str:
        if gl.message.sender_address != self.owner:
            raise ValueError("Only the owner may refresh a proof")
        domain, token = self.domain, self.token

        def observe_fn():
            return observe(domain, token)

        def validate(proposed: gl.vm.Result) -> bool:
            if not isinstance(proposed, gl.vm.Return) or type(proposed.calldata) is not str:
                return False
            try:
                return equivalent(observe_fn(), proposed.calldata)
            except Exception:
                return False

        result = json.loads(gl.vm.run_nondet(observe_fn, validate))
        number = u256(int(self.attempts) + 1)
        receipt = dump({"number": int(number), "decision": result})
        self.proofs[number] = receipt
        self.attempts = number
        if result["admitted"]:
            self.active_receipt = receipt
        return receipt
