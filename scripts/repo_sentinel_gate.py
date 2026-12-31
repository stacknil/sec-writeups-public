#!/usr/bin/env python3
"""Run the trusted-base Repo Sentinel pull-request gate."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

_BASELINE = ".reposentinel-baseline.json"
_MOVES = "policy/sentinel-moves.json"
_REVIEW_DIGEST = "f56df244a2c3aa33587daeaf689a0cb3eb6062dab8619281e24dcabad9731c49"
_Group = tuple[str, str]

PROTECTED_POLICY_FILES = frozenset(
    {
        ".reposentinel.toml",
        _BASELINE,
        _MOVES,
    }
)


@dataclass(frozen=True)
class GatePlan:
    """Deterministic inputs for one changed-file gate run."""

    changed_files: tuple[str, ...]
    deleted_files: tuple[str, ...]
    trusted_baseline: bytes | None = field(repr=False)
    reviewed_groups: frozenset[_Group] = field(default=frozenset(), repr=False)


class InvalidReview(RuntimeError):
    """The committed position review cannot be applied safely."""


class ProtectedPolicyChange(RuntimeError):
    """Raised when a pull request changes trusted scanner policy."""

    def __init__(self, paths: Sequence[str]) -> None:
        self.paths = tuple(sorted(paths))
        joined = ", ".join(self.paths)
        super().__init__(f"protected security policy changed: {joined}")


class CheckoutMismatch(RuntimeError):
    """Raised when the scanner worktree is not the requested head commit."""


class UnsafeReportPath(ValueError):
    """Raised when report cleanup could remove a repository input."""


ScannerRunner = Callable[[GatePlan, Path, Path], int]


def _run_git(
    repository: Path,
    *arguments: str,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "--no-replace-objects", *arguments],
        cwd=repository,
        check=check,
        capture_output=True,
    )


def _decode_paths(output: bytes) -> tuple[str, ...]:
    paths = {
        item.decode("utf-8", errors="surrogateescape")
        for item in output.split(b"\0")
        if item
    }
    return tuple(sorted(paths))


def _diff_paths(
    repository: Path,
    base_sha: str,
    head_sha: str,
    diff_filter: str,
) -> tuple[str, ...]:
    result = _run_git(
        repository,
        "diff",
        "--name-only",
        f"--diff-filter={diff_filter}",
        "--no-renames",
        "-z",
        base_sha,
        head_sha,
    )
    return _decode_paths(result.stdout)


def _base_blob(repository: Path, base_sha: str, path: str) -> bytes | None:
    record = _run_git(
        repository, "ls-tree", "-z", base_sha, "--", f":(literal){path}"
    ).stdout
    if not record:
        return None
    metadata, _, name = record.partition(b"\t")
    mode, kind, oid = metadata.split()
    if mode != b"100644" or kind != b"blob" or name != path.encode() + b"\0":
        raise InvalidReview("expected one regular policy file")
    return _run_git(repository, "cat-file", "blob", oid.decode("ascii")).stdout


def _base_policy(
    repository: Path, base_sha: str
) -> tuple[bytes | None, frozenset[_Group]]:
    original = _base_blob(repository, base_sha, _BASELINE)
    record = _base_blob(repository, base_sha, _MOVES)
    if record is None:
        return original, frozenset()  # Historical base, no migration.
    if hashlib.sha256(record).hexdigest() != _REVIEW_DIGEST:
        raise InvalidReview("unrecognized position review")
    review = json.loads(record)
    if (
        original is None
        or hashlib.sha256(original).hexdigest() != review["baseline_sha256"]
    ):
        raise InvalidReview("position review does not match the base baseline")

    # Both inputs are bound to the reviewed bytes. Never derive a destination
    # from the PR, its checkout, or the order in which candidates were found.
    data = json.loads(original)
    groups = set()
    for index, before, after, fingerprint in review["moves"]:
        row = data["findings"][index]
        if row["line"] != before or row["evidence"]["line"] != before:
            raise InvalidReview("inconsistent source position")
        row["line"] = row["evidence"]["line"] = after
        row["fingerprint"] = fingerprint
        groups.add((row["path"], row["evidence"]["token_sha256"]))
    return json.dumps(data, indent=2).encode() + b"\n", frozenset(groups)


def build_gate_plan(
    repository: Path,
    base_sha: str,
    head_sha: str,
) -> GatePlan:
    """Build a gate plan using only the committed base/head graph."""

    repository = repository.resolve()
    checked_out_head = _run_git(
        repository, "rev-parse", "--verify", "HEAD^{commit}"
    ).stdout.strip()
    requested_head = _run_git(
        repository, "rev-parse", "--verify", f"{head_sha}^{{commit}}"
    ).stdout.strip()
    if checked_out_head != requested_head:
        raise CheckoutMismatch("checked-out HEAD does not match requested HEAD_SHA")

    return build_gate_plan_from_graph(repository, base_sha, head_sha)


def build_gate_plan_from_graph(
    repository: Path,
    base_sha: str,
    head_sha: str,
) -> GatePlan:
    """Build a gate plan from a trusted object graph without a checkout."""

    policy_changes = _diff_paths(
        repository,
        base_sha,
        head_sha,
        "ACMRTD",
    )
    protected_changes = PROTECTED_POLICY_FILES.intersection(policy_changes)
    if protected_changes:
        raise ProtectedPolicyChange(tuple(protected_changes))

    changed_files = _diff_paths(repository, base_sha, head_sha, "ACMRT")
    deleted_files = _diff_paths(repository, base_sha, head_sha, "D")
    baseline, groups = (
        _base_policy(repository, base_sha) if changed_files else (None, frozenset())
    )
    return GatePlan(
        changed_files=changed_files,
        deleted_files=deleted_files,
        trusted_baseline=baseline,
        reviewed_groups=groups,
    )


def _needs_review(approved: set[str], observed: set[str]) -> bool:
    # Exact occurrences consume their own approval first. Only a single
    # remaining source and destination can justify a unique relocation.
    extra = observed - approved
    return bool(extra) and (len(extra) != 1 or len(approved - observed) != 1)


def _group_hits(findings: list[dict], watched: set[_Group]) -> dict[_Group, set[str]]:
    if not isinstance(findings, list):
        raise InvalidReview("expected a list of findings")
    groups: dict[_Group, set[str]] = {key: set() for key in watched}
    for row in findings:
        if row["rule_id"] == "secret.high_entropy":
            key = (row["path"], row["evidence"]["token_sha256"])
            if key in groups:
                fingerprint = row["fingerprint"]
                if not isinstance(fingerprint, str) or fingerprint in groups[key]:
                    raise InvalidReview("invalid or repeated fingerprint")
                groups[key].add(fingerprint)
    return groups


def _check_copies(plan: GatePlan, repository: Path, cwd: Path) -> int:
    """Older scanners can suppress more copies than the baseline reviewed."""
    watched = {key for key in plan.reviewed_groups if key[0] in plan.changed_files}
    if not watched:
        return 0
    if plan.trusted_baseline is None:
        raise InvalidReview("missing reviewed baseline")
    paths = sorted({key[0] for key in watched})
    output = subprocess.check_output(
        [
            sys.executable,
            "-I",
            "-m",
            "repo_sentinel",
            "scan",
            "--no-default-baseline",
            "--changed-files",
            "--format",
            "json",
            str(repository),
            "--",
            *paths,
        ],
        cwd=cwd,
    )
    try:
        report = json.loads(output)
        if "coverage" in report:
            raise InvalidReview("incomplete scan of reviewed paths")
        approved = _group_hits(json.loads(plan.trusted_baseline)["findings"], watched)
        current = _group_hits(report["findings"], watched)
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise InvalidReview("invalid input to the reviewed copy check") from error
    if not all(approved.values()):
        raise InvalidReview("missing reviewed group")
    if any(_needs_review(approved[k], current[k]) for k in watched):
        return 1
    return 0


def _run_repo_sentinel(
    plan: GatePlan,
    repository: Path,
    report_path: Path,
    *,
    execution_directory: Path | None = None,
) -> int:
    repository = repository.resolve()
    if execution_directory is not None:
        execution_directory = execution_directory.resolve()
    baseline_arguments = ["--no-default-baseline"]
    with TemporaryDirectory(prefix="repo-sentinel-base-") as temporary:
        if plan.trusted_baseline is not None:
            baseline_path = Path(temporary) / "baseline.json"
            baseline_path.write_bytes(plan.trusted_baseline)
            baseline_arguments = ["--baseline", str(baseline_path)]

        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "repo_sentinel",
                "scan",
                *baseline_arguments,
                "--changed-files",
                "--fail-on-severity",
                "error",
                "--format",
                "text",
                "--output",
                str(report_path),
                str(repository),
                "--",
                *plan.changed_files,
            ],
            cwd=execution_directory or repository,
            check=False,
        )
    if result.returncode:
        return result.returncode
    status = _check_copies(plan, repository, execution_directory or repository)
    if status:
        with report_path.open("a", encoding="utf-8") as report:
            report.write("\nAdditional or ambiguous copies require review.\n")
    return status


def _prepare_report(repository: Path, report_path: Path) -> Path:
    if report_path.is_symlink():
        raise UnsafeReportPath("report output must not be a symbolic link")
    report_path = report_path.resolve()
    if report_path.is_relative_to(repository):
        relative = report_path.relative_to(repository)
        tracked = _run_git(
            repository, "ls-files", "--cached", "-z", "--",
            f":(literal){relative.as_posix()}",
        ).stdout
        if tracked or (relative.parts and relative.parts[0].casefold() == ".git"):
            raise UnsafeReportPath("report output must not replace tracked or Git files")
    if report_path.is_file():
        report_path.unlink()
    return report_path


def run_gate(
    repository: Path,
    base_sha: str,
    head_sha: str,
    report_path: Path,
    *,
    scanner_runner: ScannerRunner = _run_repo_sentinel,
) -> int:
    """Run the gate and preserve the scanner's blocking exit status."""

    repository = repository.resolve()
    report_path = _prepare_report(repository, report_path)
    plan = build_gate_plan(repository, base_sha, head_sha)

    return run_gate_plan(
        plan,
        repository,
        report_path,
        scanner_runner=scanner_runner,
    )


def run_gate_plan(
    plan: GatePlan,
    repository: Path,
    report_path: Path,
    *,
    scanner_runner: ScannerRunner = _run_repo_sentinel,
) -> int:
    """Run an established plan against a prepared data-only repository."""

    print(f"Changed files: {len(plan.changed_files)}")
    print(f"Deleted files (audit-only): {len(plan.deleted_files)}")
    if plan.deleted_files:
        print(
            "Deleted paths are not sent to the changed-file scanner; "
            "repository-level effects remain visible in Baseline audit "
            "(non-blocking)."
        )

    if not plan.changed_files:
        print("No non-deleted changed files; the blocking gate has nothing to scan.")
        return 0

    if plan.trusted_baseline is None:
        print("No baseline at BASE_SHA; PR-head default baseline is disabled.")
    else:
        print("Using .reposentinel-baseline.json from BASE_SHA.")
        if plan.reviewed_groups:
            print("Using reviewed positions from BASE_SHA.")

    status = scanner_runner(plan, repository, report_path)
    if report_path.is_file():
        print(report_path.read_text(encoding="utf-8"), end="")

    if status != 0:
        message = "Changed-file error findings block this pull request."
        print(message, file=sys.stderr)
        return status

    print("Changed-file error gate passed; warnings and coverage skips are report-only.")
    return 0


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    description = "Run the trusted-base Repo Sentinel pull-request gate."
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("repo-sentinel-changed.txt"),
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    repository = args.repository.resolve()
    report_path = args.output
    if not report_path.is_absolute():
        report_path = repository / report_path

    try:
        return run_gate(
            repository,
            args.base_sha,
            args.head_sha,
            report_path,
        )
    except ProtectedPolicyChange as error:
        for path in error.paths:
            print(f"Protected security policy changed: {path}", file=sys.stderr)
        print(
            "Require dedicated policy review before this pull request can merge.",
            file=sys.stderr,
        )
        return 1
    except (CheckoutMismatch, UnsafeReportPath, InvalidReview) as error:
        print(f"Repo Sentinel gate refused unsafe inputs: {error}", file=sys.stderr)
        return 2
    except (OSError, subprocess.CalledProcessError, UnicodeError) as error:
        print(f"Repo Sentinel gate could not establish trusted inputs: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
