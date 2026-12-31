"""Check the reviewed positions against a frozen Git tree with an installed CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
REVIEW = "6ccf2cc62e0b10ed19ff96b86a3fa208c0757de0"
BASELINE = ".reposentinel-baseline.json"
MOVES = "policy/sentinel-moves.json"


def _blob(path: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", "show", f"{REVIEW}:{path}"], cwd=ROOT
    )


def _run(root: Path, *args: str) -> dict:
    output = subprocess.check_output(
        [sys.executable, "-I", "-m", "repo_sentinel", *args], cwd=root
    )
    return json.loads(output)


def _key(item: dict) -> tuple:
    return (
        item["path"],
        item["rule_id"],
        item["rule_version"],
        item["severity"],
        item["kind"],
        item["entropy"],
        item["evidence"]["token_sha256"],
    )


def verify(original: bytes, review: dict, findings: list[dict]) -> bytes:
    """Independently reconstruct the candidate from the frozen scan."""
    if (
        review["reviewed_commit"] != REVIEW
        or review["baseline_sha256"] != hashlib.sha256(original).hexdigest()
    ):
        raise ValueError("wrong source for the reviewed positions")
    baseline = json.loads(original)
    rows = baseline["findings"]
    if baseline["schema_version"] != 1 or len(rows) != 436:
        raise ValueError("unexpected review scope")
    current = {r["fingerprint"]: r for r in findings}
    if len(current) != len(findings):
        raise ValueError("duplicate scan fingerprint")
    old_ids = {r["fingerprint"] for r in rows}
    seen = set()
    targets = set()
    for index, before, after, target in review["moves"]:
        if type(index) is not int or not 0 <= index < len(rows) or index in seen:
            raise ValueError("invalid or repeated source")
        if type(before) is not int or type(after) is not int or after < 1:
            raise ValueError("invalid position")
        row = rows[index]
        if row["fingerprint"] in current or target in old_ids or target in targets:
            raise ValueError("attempt to displace or reuse an exact match")
        match = current.get(target)
        if (
            not match
            or _key(row) != _key(match)
            or row["kind"] != "high_entropy"
            or before == after
            or row["line"] != before
            or row["evidence"]["line"] != before
            or match["line"] != after
            or match["evidence"]["line"] != after
        ):
            raise ValueError("unverified move")
        row["line"] = row["evidence"]["line"] = after
        row["fingerprint"] = target
        seen.add(index)
        targets.add(target)
    if len(seen) != 28:
        raise ValueError("incomplete review")
    return (json.dumps(baseline, indent=2) + "\n").replace("\n", "\r\n").encode()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Also audit the current checkout with the verified candidate.",
    )
    args = parser.parse_args()
    review = json.loads((ROOT / MOVES).read_bytes())
    original = _blob(BASELINE)
    rows = json.loads(original)["findings"]
    paths = {rows[i]["path"] for i, *_ in review["moves"]}
    with TemporaryDirectory() as temp:
        root = Path(temp) / "snapshot"
        root.mkdir()
        for name in sorted(paths | {".gitignore", "LICENSE", ".reposentinel.toml"}):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(_blob(name))
        findings = _run(root, "scan", "--no-default-baseline", "--format", "json", ".")
        candidate = verify(original, review, findings["findings"])
        path = Path(temp) / "candidate.json"

        def audit_using(data: bytes) -> dict:
            path.write_bytes(data)
            return _run(
                root,
                "baseline",
                "audit",
                "--baseline",
                str(path),
                "--format",
                "json",
                ".",
            )

        old = audit_using(original)
        audit = audit_using(candidate)
        drift = {r["baseline"]["fingerprint"] for r in old["ambiguous"]}
        selected = {rows[i]["fingerprint"] for i, *_ in review["moves"]}
        if drift != selected:
            raise ValueError("review does not cover exactly the ambiguous rows")
        active = {r["fingerprint"] for r in audit["active"]}
        expected = {fp for *_, fp in review["moves"]}
        if audit["ambiguous"] or not expected <= active:
            raise ValueError("reviewed moves did not become exact matches")
        before = {r["fingerprint"] for r in old["unmatched"]}
        after = {r["fingerprint"] for r in audit["unmatched"]}
        if not expected <= before or before - expected != after:
            raise ValueError("unexpected change to the visible findings")
        if args.audit:
            current = _run(
                ROOT,
                "baseline",
                "audit",
                "--baseline",
                str(path),
                "--format",
                "json",
                ".",
            )
            print(json.dumps(current["summary"], sort_keys=True))
            return
        print(
            f"Verified {len(expected)} positions in {len(paths)} files at {REVIEW[:7]}."
        )


if __name__ == "__main__":
    main()
