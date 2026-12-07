"""Generate a synthetic study, or replay its public evidence without private keys."""
import argparse
import copy
import gzip
import json
from pathlib import Path
import platform
import secrets
import tempfile

from protocol import (ACTION, AUTHORIZERS, POLICY, PROFILE, ROLES, Tree, attest,
                      check_event, check_opening, crypto, digest, inspect_event,
                      public_keys, replay)

HERE = Path(__file__).resolve().parent


def require(condition, name):
    if not condition:
        raise RuntimeError(name)


def rejection(call, reason):
    try:
        call()
    except ValueError as error:
        require(str(error) == reason, f"unexpected rejection: {error}")
        return
    raise RuntimeError(f"expected rejection: {reason}")


def setup(texts, private, public):
    tree = Tree(secrets.token_hex(16), texts)
    manifest = {"profile": PROFILE, "policy": POLICY, "vault": tree.vault,
                "root": tree.root, "count": len(texts),
                "keys": {role: key.read_text() for role, key in public.items()}}
    genesis = attest("genesis", manifest, AUTHORIZERS, private)
    return tree, manifest, genesis


def evidence(context, previous, index, private, *, readings=(True, True), action=ACTION):
    body = {"context": context, "previous": previous, "index": index, "action": action,
            "reading_a": readings[0], "reading_b": readings[1]}
    return {"body": body, "signatures": attest("evidence", body, ("observer",), private)}


def event(context, previous, seq, index, receipt, private):
    body = {"context": context, "previous": previous, "seq": seq, "index": index,
            "action": ACTION, "op": "withdraw" if receipt is None else "grant",
            "evidence_id": None if receipt is None else digest("evidence", receipt)}
    return {"event": body, "signatures": attest("event", body, AUTHORIZERS, private),
            "evidence": receipt}


def fixture_checkpoint(manifest, records):
    context = digest("genesis", manifest)
    return {"genesis": context, "head": digest("entry", records[-1]) if records else context}


def verify_fixture(data, pin, directory):
    manifest = data["manifest"]
    keys = public_keys(manifest, directory)
    genesis, records = data["genesis"], data["journal"]
    require(len(records) == 3, "expected grant, withdrawal, reconsideration")
    require(replay(manifest, genesis, records, pin, keys) == {0}, "final authorization")
    prefix_states = [sorted(replay(manifest, genesis, records[:n],
                                   fixture_checkpoint(manifest, records[:n]), keys))
                     for n in (0, 1, 2)]
    require(prefix_states == [[], [0], []], "historical permission states")
    rejection(lambda: replay(manifest, genesis, records[:-1], pin, keys), "pinned latest head")
    check_opening(manifest, data["opening"])
    require(data["opening"]["index"] == 0, "expected slot 0 opening")
    wrong = data["wrong_candidate"]
    context = pin["genesis"]
    target, attested, candidate = inspect_event(manifest, context, context, 1, wrong, keys, set())
    require((target, attested, candidate) == (0, 1, {0}), "wrong-slot control")
    rejection(lambda: check_event(manifest, context, context, 1, wrong, keys, set()),
              "evidence belongs to another hypothesis")
    return {"granted_slots_by_prefix": prefix_states + [[0]], "wrong_candidate_target": target,
            "wrong_candidate_evidence_slot": attested, "wrong_candidate_all_signatures_valid": True,
            "wrong_candidate_strictly_rejected": True, "historical_opening_valid": True,
            "truncated_journal_rejected_against_final_pin": True}


def disclosure_world(hidden, target, private, public):
    texts = ["public calibration hypothesis", hidden, "sealed " + secrets.token_hex(16),
             "sealed " + secrets.token_hex(16)]
    tree, manifest, genesis = setup(texts, private, public)
    context = digest("genesis", manifest)
    receipt = evidence(context, context, target, private)
    record = event(context, context, 1, target, receipt, private)
    require(replay(manifest, genesis, [record], fixture_checkpoint(manifest, [record]), public)
            == {target}, "disclosure-world replay")
    journal = {"manifest": manifest, "genesis": genesis, "journal": [record]}
    opened = tree.opening(0)
    check_opening(manifest, opened)
    # The reader chooses the second opening after inspecting the journal.
    public_bytes = crypto.canonical(journal)
    observed = json.loads(public_bytes)["journal"][0]["event"]["index"]
    second = tree.opening(observed)
    check_opening(manifest, second)
    recipient_bytes = crypto.canonical([journal, opened])
    for text, salt in zip(texts[1:], tree.salts[1:]):
        require(text.encode() not in recipient_bytes and salt.encode() not in recipient_bytes,
                "unopened literal or raw salt occurred in the serialized first view")
    require(opened["text"].encode() not in public_bytes and opened["salt"].encode() not in public_bytes,
            "opening appeared in journal-only view")
    require(second["text"] == texts[observed], "adaptive opening")
    if observed == 1:
        require(opened["path"][-1] == second["path"][-1], "shared sibling")
    # Only record public features or aggregate observations. Do not export other openings.
    return {"count": manifest["count"], "target": observed, "evidence_slot": receipt["body"]["index"],
            "readings": [receipt["body"]["reading_a"], receipt["body"]["reading_b"]],
            "public_bytes": len(public_bytes), "journal_plus_first_opening_bytes": len(recipient_bytes),
            "first_opened_slots": [0], "second_opened_slots": [0, observed],
            "sibling_hashes_per_opening": len(opened["path"]),
            "sibling_digest_bytes_per_opening": sum(len(bytes.fromhex(x)) for x in opened["path"]),
            "unopened_plaintext_literal_hits": 0, "unopened_raw_salt_hits": 0}


def generate(output):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        pairs = {role: crypto.keys(directory, role, alg) for role, (alg, _) in ROLES.items()}
        private = {role: pair[0] for role, pair in pairs.items()}
        public = {role: pair[1] for role, pair in pairs.items()}
        texts = ["synthetic apparatus drift"] + ["sealed " + secrets.token_hex(16) for _ in range(3)]
        tree, manifest, genesis = setup(texts, private, public)
        context = digest("genesis", manifest)
        receipts = [evidence(context, context, i, private) for i in range(4)]
        rows = []
        for target in range(4):
            for slot, receipt in enumerate(receipts):
                record = event(context, context, 1, target, receipt, private)
                args = (manifest, context, context, 1, record, public, set())
                grant_slot, evidence_slot, candidate = inspect_event(*args)
                require((grant_slot, evidence_slot, candidate) == (target, slot, {target}), "control")
                if target == slot:
                    require(check_event(*args) == {target}, "scoped positive control")
                else:
                    rejection(lambda: check_event(*args), "evidence belongs to another hypothesis")
                rows.append({"grant": target, "evidence": slot, "control": "accept",
                             "scoped": "accept" if target == slot else "reject"})
                if target == 0 and slot == 0:
                    first = record
                if target == 0 and slot == 1:
                    wrong = record

        prev = digest("entry", first)
        withdrawn = event(context, prev, 2, 0, None, private)
        prev = digest("entry", withdrawn)
        again = event(context, prev, 3, 0, evidence(context, prev, 0, private), private)
        records = [first, withdrawn, again]
        pin = fixture_checkpoint(manifest, records)
        archive = {"manifest": manifest, "genesis": genesis, "journal": records,
                   "opening": tree.opening(0), "wrong_candidate": wrong}
        replay_summary = verify_fixture(archive, pin, directory)

        # Two possible external origins, one identical signed receipt. The verifier
        # has no sensor or trusted measurement channel for the external origin.
        origin_boundary = []
        for external_origin in (0, 1):
            accepted = check_event(manifest, context, context, 1, first, public, set())
            origin_boundary.append({"assumed_external_origin": external_origin,
                                    "attested_slot": first["evidence"]["body"]["index"],
                                    "accepted_slots": sorted(accepted)})
        require(origin_boundary[1]["accepted_slots"] == [0], "mislabeled-origin boundary")

        negative = {}
        def denied(label, receipt, why):
            rec = event(context, context, 1, 0, receipt, private)
            rejection(lambda: check_event(manifest, context, context, 1, rec, public, set()), why)
            negative[label] = why

        for a, b in ((False, True), (True, False), (False, False)):
            denied(f"readings_{int(a)}{int(b)}", evidence(context, context, 0, private,
                   readings=(a, b)), "evidence threshold")
        denied("receipt_for_different_action", evidence(context, context, 0, private,
               action="publish"), "evidence scope")
        denied("receipt_for_different_genesis", evidence("f"*128, context, 0, private), "evidence scope")
        denied("receipt_from_different_checkpoint", evidence(context, prev, 0, private), "evidence scope")

        removed = copy.deepcopy(first)
        del removed["signatures"]["reviewer"]
        rejection(lambda: check_event(manifest, context, context, 1, removed, public, set()),
                  "required signatures")
        negative["missing_reviewer"] = "required signatures"
        bad = copy.deepcopy(receipts[0])
        bad["signatures"]["observer"] = receipts[1]["signatures"]["observer"]
        denied("different_receipt_signature", bad, "OpenSSL operation failed: pkeyutl")

        for key, value in (("index", 1), ("text", texts[0] + "."), ("salt", "0"*64),
                           ("path", ["0"*128, "0"*128])):
            changed = dict(archive["opening"], **{key: value})
            rejection(lambda: check_opening(manifest, changed), "opening root")
            negative[f"opening_changed_{key}"] = "opening root"

        short = "H-" + secrets.token_hex(8)
        long = "H-" + secrets.token_hex(2048)
        same_metadata = [disclosure_world(hidden, 1, private, public) for hidden in (short, long)]
        require(same_metadata[0] == same_metadata[1], "fixed-metadata measured features differ")
        # In the second pair the public agenda encodes which of two hidden alternatives was favored.
        worlds = [disclosure_world(hidden, slot, private, public) for hidden, slot in
                  ((short, 1), (long, 2))]
        predictions = [view["target"] - 1 for view in worlds]
        require(predictions == [0, 1], "public schedule distinguisher")
        result = {"profile": PROFILE, "runtime": {"python": platform.python_version(),
                  "openssl": crypto.cli("version").decode().strip()}, "signed_grant_matrix": rows,
                  "controls": negative, "public_replay": replay_summary,
                  "identical_receipt_external_origin_boundary": origin_boundary,
                  "disclosure": {"hidden_utf8_bytes": [len(short), len(long)],
                  "fixed_metadata_worlds": same_metadata, "revealing_schedule_worlds": worlds,
                  "schedule_world_predictions": predictions}}
        output.mkdir(parents=True, exist_ok=True)
        (output/"public-fixture.json.gz").write_bytes(gzip.compress(crypto.canonical(archive), mtime=0))
        for name, obj in (("checkpoint.json", pin), ("results.json", result)):
            (output/name).write_text(json.dumps(obj, indent=2) + "\n")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    run = commands.add_parser("run", help="generate fresh evidence in a new directory")
    run.add_argument("output", type=Path)
    verify = commands.add_parser("verify", help="replay the archived signed fixture")
    verify.add_argument("directory", type=Path, nargs="?", default=HERE)
    args = parser.parse_args()
    if args.mode == "run":
        if args.output.exists() and any(args.output.iterdir()):
            parser.error("choose a new or empty output directory")
        result = generate(args.output)
        print(f"{len(result['signed_grant_matrix'])} signed comparisons; "
              f"{len(result['controls'])} additional rejections; four disclosure worlds")
    else:
        archive = json.loads(gzip.decompress((args.directory/"public-fixture.json.gz").read_bytes()))
        checkpoint = json.loads((args.directory/"checkpoint.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(verify_fixture(archive, checkpoint, Path(tmp)), indent=2))


if __name__ == "__main__":
    main()
