"""Public verifier and salted Merkle openings for the synthetic PQ-002B profile."""
import importlib.util
from pathlib import Path
import secrets

# Share the exact OpenSSL adapter and canonical encoding used by the adjacent study.
adapter_path = Path(__file__).resolve().parents[1] / "EFMW-SAM-PQ-002" / "run.py"
spec = importlib.util.spec_from_file_location("sam_pq_crypto", adapter_path)
crypto = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crypto)

PROFILE = "EFMW-SAM-PQ-002B/v1"
ACTION = "replicate"
POLICY = "two signed positive readings for this root, checkpoint, slot and action/v1"
ROLES = {"principal": ("ML-DSA-65", 3309), "reviewer": ("SLH-DSA-SHA2-128s", 7856),
         "observer": ("ML-DSA-65", 3309)}
AUTHORIZERS = ("principal", "reviewer")
need = crypto.need


def digest(tag, obj):
    return crypto.digest(f"{PROFILE}/{tag}", obj)


def exact_fields(obj, fields):
    need(isinstance(obj, dict) and obj.keys() == set(fields.split()), "unexpected record fields")


def natural(value):
    return type(value) is int and value >= 0


def valid_count(n):
    return natural(n) and n >= 2 and (n & (n - 1)) == 0


class Tree:
    def __init__(self, vault, texts):
        need(valid_count(len(texts)) and all(type(x) is str for x in texts), "tree shape")
        self.vault = vault
        self.texts = list(texts)
        self.salts = [secrets.token_hex(32) for _ in texts]
        leaves = [digest("leaf", [vault, i, s, t]) for i, (s, t) in
                  enumerate(zip(self.salts, self.texts))]
        self.levels = [leaves]
        while len(self.levels[-1]) > 1:
            row = self.levels[-1]
            self.levels.append([digest("node", row[i:i+2]) for i in range(0, len(row), 2)])
        self.root = self.levels[-1][0]

    def opening(self, index):
        need(natural(index) and index < len(self.texts), "slot")
        j, path = index, []
        for level in self.levels[:-1]:
            path.append(level[j ^ 1])
            j //= 2
        return {"index": index, "text": self.texts[index], "salt": self.salts[index], "path": path}


def check_opening(manifest, opening):
    exact_fields(opening, "index text salt path")
    j = opening["index"]
    n = manifest["count"]
    need(valid_count(n) and natural(j) and j < n, "opening index")
    need(isinstance(opening["text"], str) and crypto.hexstr(opening["salt"], 64), "leaf data")
    path = opening["path"]
    need(isinstance(path, list) and len(path) == n.bit_length() - 1, "path depth")
    value = digest("leaf", [manifest["vault"], j, opening["salt"], opening["text"]])
    for sibling in path:
        need(crypto.hexstr(sibling, 128), "sibling encoding")
        pair = [sibling, value] if j % 2 else [value, sibling]
        value = digest("node", pair)
        j //= 2
    need(value == manifest["root"], "opening root")


def attest(kind, body, roles, keys):
    return {role: crypto.sign(keys[role], f"{PROFILE}/{kind}/{role}", body) for role in roles}


def authenticate(kind, body, signatures, roles, keys):
    need(isinstance(signatures, dict) and signatures.keys() == set(roles), "required signatures")
    for role in roles:
        crypto.verify(keys[role], f"{PROFILE}/{kind}/{role}", body, signatures[role], ROLES[role][1])


def public_keys(manifest, directory):
    exact_fields(manifest, "profile policy vault count root keys")
    need(manifest["profile"] == PROFILE and manifest["policy"] == POLICY, "profile or policy")
    need(crypto.hexstr(manifest["vault"], 32) and crypto.hexstr(manifest["root"], 128)
         and valid_count(manifest["count"]), "invalid manifest")
    exact_fields(manifest["keys"], "principal reviewer observer")
    keys = {}
    for role, pem in manifest["keys"].items():
        need(isinstance(pem, str) and pem.startswith("-----BEGIN PUBLIC KEY-----\n"), "public key")
        keys[role] = directory / f"{role}.pub"
        keys[role].write_text(pem, encoding="ascii")
    need(len(set(manifest["keys"].values())) == len(ROLES), "distinct role keys")
    return keys


def inspect_event(manifest, context, before, seq, record, keys, authorized):
    """Authenticate and parse a candidate. The caller must bind the two returned slot IDs."""
    exact_fields(record, "event signatures evidence")
    event = record["event"]
    exact_fields(event, "context previous seq op action index evidence_id")
    need(event["context"] == context and event["previous"] == before
         and natural(event["seq"]) and event["seq"] == seq, "journal position")
    index = event["index"]
    need(natural(index) and index < manifest["count"] and event["action"] == ACTION, "grant target")
    authenticate("event", event, record["signatures"], AUTHORIZERS, keys)
    evidence = record["evidence"]
    if event["op"] == "withdraw":
        need(index in authorized and evidence is None and event["evidence_id"] is None, "withdrawal")
        return index, index, authorized - {index}

    need(event["op"] == "grant" and index not in authorized, "grant transition")
    exact_fields(evidence, "body signatures")
    need(digest("evidence", evidence) == event["evidence_id"], "evidence digest")
    body = evidence["body"]
    exact_fields(body, "context previous index action reading_a reading_b")
    authenticate("evidence", body, evidence["signatures"], ("observer",), keys)
    need(body["context"] == context and body["previous"] == before
         and body["action"] == ACTION, "evidence scope")
    need(natural(body["index"]) and body["index"] < manifest["count"], "evidence index")
    need(body["reading_a"] is True and body["reading_b"] is True, "evidence threshold")
    return index, body["index"], authorized | {index}


def check_event(manifest, context, before, seq, record, keys, authorized):
    target, attested, after = inspect_event(manifest, context, before, seq, record, keys, authorized)
    need(target == attested, "evidence belongs to another hypothesis")
    return after


def replay(manifest, genesis, records, checkpoint, keys):
    exact_fields(checkpoint, "genesis head")
    context = digest("genesis", manifest)
    need(checkpoint["genesis"] == context, "pinned genesis")
    authenticate("genesis", manifest, genesis, AUTHORIZERS, keys)
    authorized, previous = set(), context
    for seq, record in enumerate(records, start=1):
        authorized = check_event(manifest, context, previous, seq, record, keys, authorized)
        previous = digest("entry", record)
    need(checkpoint["head"] == previous, "pinned latest head")
    return authorized
