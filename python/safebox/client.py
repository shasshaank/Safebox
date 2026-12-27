"""Subprocess client wrapping the authoritative native SafeBox C++ CLI.

Security invariants:
- Never uses shell=True or shell string concatenation.
- Never silently approves or promotes candidates.
- Redacts signing-key paths from exception messages and logs.
- Preserves native exit codes and distinguishes execution/infra errors from
  verification failures.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Sequence

from .policy import PolicyValidationResult
from .results import (
    AnalyzeResult,
    ApproveResult,
    BinaryNotFoundError,
    ExecutionError,
    InvalidConfigError,
    PromoteResult,
    ReviewResult,
    SafeBoxTimeoutError,
    VerifyEvidenceResult,
    VerifyResult,
    WrapResult,
)


def _redact(text: str, secrets: Sequence[str]) -> str:
    out = text
    for s in secrets:
        if s:
            out = out.replace(s, "<REDACTED>")
    return out


def resolve_native_binary(binary: str | Path | None = None) -> str:
    """Resolve the authoritative native `safebox` binary without downloading anything.

    Search order when `binary` is omitted:
      1. `SAFEBOX_BINARY` environment variable
      2. `safebox` on `PATH`
      3. `./build/safebox` relative to current working directory
    """
    if binary is not None:
        candidate = str(binary)
        if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            raise BinaryNotFoundError(
                f"SafeBox binary not found or not executable: {candidate}"
            )
        return candidate

    env_bin = os.environ.get("SAFEBOX_BINARY")
    if env_bin:
        if not os.path.isfile(env_bin) or not os.access(env_bin, os.X_OK):
            raise BinaryNotFoundError(
                f"SAFEBOX_BINARY is set but not executable: {env_bin}"
            )
        return env_bin

    on_path = shutil.which("safebox")
    if on_path:
        return on_path

    default_local = "./build/safebox"
    if os.path.isfile(default_local) and os.access(default_local, os.X_OK):
        return default_local

    raise BinaryNotFoundError(
        "SafeBox native binary not found. Build it with `cmake -S runtime -B build && cmake --build build`, "
        "pass `SafeBox(binary=...)`, or set SAFEBOX_BINARY."
    )


class SafeBox:
    """Thin typed Python facade over the native `safebox` binary."""

    def __init__(self, binary: str | Path | None = None, default_timeout: float = 60.0) -> None:
        if default_timeout <= 0:
            raise InvalidConfigError("default_timeout must be positive")
        self.binary = resolve_native_binary(binary)
        self.default_timeout = default_timeout

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float | None = None,
        redact_values: Sequence[str] = (),
    ) -> subprocess.CompletedProcess[str]:
        eff_timeout = self.default_timeout if timeout is None else timeout
        if eff_timeout <= 0:
            raise InvalidConfigError("timeout must be positive")
        cmd = [self.binary, *args]
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise BinaryNotFoundError(f"SafeBox binary not executable: {self.binary}") from exc
        except subprocess.TimeoutExpired as exc:
            msg = _redact(f"SafeBox command timed out after {eff_timeout}s: {args[0] if args else ''}", redact_values)
            raise SafeBoxTimeoutError(msg) from exc

    @staticmethod
    def _parse_json(
        proc: subprocess.CompletedProcess[str],
        redact_values: Sequence[str] = (),
    ) -> dict[str, Any]:
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ExecutionError(
                _redact(f"Invalid JSON returned by SafeBox: {exc}", redact_values),
                returncode=proc.returncode,
                stdout=_redact(proc.stdout, redact_values),
                stderr=_redact(proc.stderr, redact_values),
            ) from exc
        if not isinstance(data, dict):
            raise ExecutionError(
                "Expected JSON object from SafeBox",
                returncode=proc.returncode,
                stdout=_redact(proc.stdout, redact_values),
                stderr=_redact(proc.stderr, redact_values),
            )
        return data

    def analyze(
        self,
        repo: str | Path,
        base: str = "HEAD",
        *,
        test_patterns: Sequence[str] = (),
        timeout: float | None = None,
    ) -> AnalyzeResult:
        args = ["analyze", "--repo", str(repo), "--base", base, "--format", "json"]
        for pat in test_patterns:
            args.extend(["--test-pattern", pat])
        proc = self._run(args, timeout=timeout)
        if proc.returncode != 0:
            raise ExecutionError(
                f"analyze failed (rc={proc.returncode}): {proc.stderr.strip()}",
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        data = self._parse_json(proc)
        return AnalyzeResult(
            ok=True,
            returncode=proc.returncode,
            raw=data,
            baseline_oid=str(data.get("baseline_oid", "")),
            head_oid=str(data.get("head_oid", "")),
            changes_count=len(data.get("change_set", [])),
            stdout=proc.stdout,
            stderr=proc.stderr,
        )

    def verify(
        self,
        repo: str | Path,
        policy: str | Path,
        evidence_dir: str | Path,
        *,
        base: str = "HEAD",
        signing_key: str | Path | None = None,
        test_patterns: Sequence[str] = (),
        timeout: float | None = None,
    ) -> VerifyResult:
        secrets = [str(signing_key)] if signing_key else []
        args = [
            "verify",
            "--repo", str(repo),
            "--base", base,
            "--policy", str(policy),
            "--evidence-dir", str(evidence_dir),
        ]
        if signing_key:
            args.extend(["--signing-key", str(signing_key)])
        for pat in test_patterns:
            args.extend(["--test-pattern", pat])
        proc = self._run(args, timeout=timeout, redact_values=secrets)
        data = self._parse_json(proc, redact_values=secrets)
        return VerifyResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            returncode=proc.returncode,
            status=str(data.get("run_status", "")),
            evidence_dir=str(evidence_dir),
            run_id=str(data.get("run_id", "")),
            workflow_mode=str(data.get("workflow_mode", "snapshot")),
            lifecycle_state=str(data.get("lifecycle_state", "")),
            failure_state=str(data.get("failure_state", "")),
            baseline_oid=str(data.get("baseline_oid", "")),
            candidate_id=str(data.get("candidate_id", "")),
            policy_id=str(data.get("policy_id", "")),
            policy_sha256=str(data.get("policy_sha256", "")),
            manifest_path=str(data.get("manifest_path", "")),
            manifest_sha256=str(data.get("manifest_sha256", "")),
            signed=bool(data.get("signed", False)),
            bundle_complete=bool(data.get("bundle_complete", False)),
            security_enforcement_complete=bool(data.get("security_enforcement_complete", False)),
            summary=dict(data.get("summary", {})),
            error=_redact(str(data.get("error", "")), secrets),
            raw=data,
        )

    def wrap(
        self,
        repo: str | Path,
        policy: str | Path,
        evidence_dir: str | Path,
        agent_command: Sequence[str],
        *,
        base: str = "HEAD",
        signing_key: str | Path | None = None,
        agent_timeout_ms: int | None = None,
        test_patterns: Sequence[str] = (),
        timeout: float | None = None,
    ) -> WrapResult:
        if not agent_command:
            raise InvalidConfigError("agent_command must not be empty")
        secrets = [str(signing_key)] if signing_key else []
        args = [
            "wrap",
            "--repo", str(repo),
            "--base", base,
            "--policy", str(policy),
            "--evidence-dir", str(evidence_dir),
        ]
        if signing_key:
            args.extend(["--signing-key", str(signing_key)])
        if agent_timeout_ms is not None:
            args.extend(["--agent-timeout-ms", str(agent_timeout_ms)])
        for pat in test_patterns:
            args.extend(["--test-pattern", pat])
        args.append("--")
        args.extend(agent_command)
        proc = self._run(args, timeout=timeout, redact_values=secrets)
        data = self._parse_json(proc, redact_values=secrets)
        return WrapResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            returncode=proc.returncode,
            status=str(data.get("run_status", "")),
            evidence_dir=str(evidence_dir),
            run_id=str(data.get("run_id", "")),
            workflow_mode="wrap",
            lifecycle_state=str(data.get("lifecycle_state", "")),
            failure_state=str(data.get("failure_state", "")),
            baseline_oid=str(data.get("baseline_oid", "")),
            candidate_id=str(data.get("candidate_id", "")),
            policy_id=str(data.get("policy_id", "")),
            policy_sha256=str(data.get("policy_sha256", "")),
            manifest_path=str(data.get("manifest_path", "")),
            manifest_sha256=str(data.get("manifest_sha256", "")),
            signed=bool(data.get("signed", False)),
            bundle_complete=bool(data.get("bundle_complete", False)),
            security_enforcement_complete=bool(data.get("security_enforcement_complete", False)),
            summary=dict(data.get("summary", {})),
            error=_redact(str(data.get("error", "")), secrets),
            agent=dict(data.get("agent", {})),
            egress=dict(data.get("egress", {})),
            raw=data,
        )

    def review(
        self,
        evidence_dir: str | Path,
        *,
        public_key: str | Path | None = None,
        timeout: float | None = None,
    ) -> ReviewResult:
        args = ["review", str(evidence_dir), "--format", "json"]
        if public_key:
            args.extend(["--public-key", str(public_key)])
        proc = self._run(args, timeout=timeout)
        data = self._parse_json(proc)
        return ReviewResult(
            ok=(proc.returncode == 0),
            returncode=proc.returncode,
            evidence_valid=bool(data.get("evidence_valid", False)),
            run_status=str(data.get("run_status", "")),
            signature_status=str(data.get("signature_status", "")),
            approved=bool(data.get("approved", False)),
            raw=data,
        )

    def approve(
        self,
        evidence_dir: str | Path,
        *,
        public_key: str | Path | None = None,
        require_signature: bool = False,
        approver: str = "human",
        note: str = "",
        approval_file: str | Path | None = None,
        timeout: float | None = None,
    ) -> ApproveResult:
        args = ["approve", str(evidence_dir), "--approver", approver]
        if public_key:
            args.extend(["--public-key", str(public_key)])
        if require_signature:
            args.append("--require-signature")
        if note:
            args.extend(["--note", note])
        if approval_file:
            args.extend(["--approval-file", str(approval_file)])
        proc = self._run(args, timeout=timeout)
        data = self._parse_json(proc)
        return ApproveResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            returncode=proc.returncode,
            approval_path=str(data.get("approval_path", "")),
            run_id=str(data.get("run_id", "")),
            candidate_id=str(data.get("candidate_id", "")),
            manifest_sha256=str(data.get("manifest_sha256", "")),
            signature_verified=bool(data.get("signature_verified", False)),
            error=str(data.get("error", "")),
            raw=data,
        )

    def promote(
        self,
        evidence_dir: str | Path,
        repo: str | Path,
        *,
        public_key: str | Path | None = None,
        require_signature: bool = False,
        approval_file: str | Path | None = None,
        timeout: float | None = None,
    ) -> PromoteResult:
        args = ["promote", str(evidence_dir), "--repo", str(repo)]
        if public_key:
            args.extend(["--public-key", str(public_key)])
        if require_signature:
            args.append("--require-signature")
        if approval_file:
            args.extend(["--approval-file", str(approval_file)])
        proc = self._run(args, timeout=timeout)
        data = self._parse_json(proc)
        return PromoteResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            returncode=proc.returncode,
            failure_state=str(data.get("failure_state", "")),
            applied_changes=int(data.get("applied_changes", 0)),
            applied_paths=list(data.get("applied_paths", [])),
            rolled_back=bool(data.get("rolled_back", False)),
            error=str(data.get("error", "")),
            raw=data,
        )

    def verify_evidence(
        self,
        evidence_dir: str | Path,
        *,
        public_key: str | Path | None = None,
        timeout: float | None = None,
    ) -> VerifyEvidenceResult:
        args = ["verify-evidence", str(evidence_dir)]
        if public_key:
            args.extend(["--public-key", str(public_key)])
        proc = self._run(args, timeout=timeout)
        data = self._parse_json(proc)
        return VerifyEvidenceResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            returncode=proc.returncode,
            manifest_valid=bool(data.get("manifest_valid", False)),
            schema_supported=bool(data.get("schema_supported", False)),
            bundle_complete=bool(data.get("bundle_complete", False)),
            artifacts_valid=bool(data.get("artifacts_valid", False)),
            signature_status=str(data.get("signature_status", "")),
            errors=list(data.get("errors", [])),
            raw=data,
        )

    def validate_policy(self, policy_path: str | Path, *, timeout: float | None = None) -> PolicyValidationResult:
        proc = self._run(["policy", "validate", str(policy_path)], timeout=timeout)
        data = self._parse_json(proc)
        return PolicyValidationResult(
            ok=(proc.returncode == 0 and bool(data.get("ok", False))),
            schema_version=str(data.get("schema_version", "")),
            policy_id=str(data.get("policy_id", "")),
            policy_sha256=str(data.get("policy_sha256", "")),
            migrated_from_legacy=bool(data.get("migrated_from_legacy", False)),
            warnings=list(data.get("warnings", [])),
            errors=list(data.get("errors", [])),
            raw=data,
        )

    def policy_id(self, policy_path: str | Path, *, timeout: float | None = None) -> str:
        proc = self._run(["policy", "id", str(policy_path)], timeout=timeout)
        if proc.returncode != 0:
            raise ExecutionError(
                f"policy id failed (rc={proc.returncode}): {proc.stderr.strip()}",
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        return proc.stdout.strip()

    def policy_defaults(self, *, timeout: float | None = None) -> dict[str, Any]:
        proc = self._run(["policy", "defaults"], timeout=timeout)
        if proc.returncode != 0:
            raise ExecutionError("policy defaults failed", returncode=proc.returncode, stderr=proc.stderr)
        return self._parse_json(proc)

    def policy_template(self, name: str, *, timeout: float | None = None) -> dict[str, Any]:
        proc = self._run(["policy", "template", name], timeout=timeout)
        if proc.returncode != 0:
            raise ExecutionError(
                f"policy template failed (rc={proc.returncode}): {proc.stderr.strip()}",
                returncode=proc.returncode,
                stderr=proc.stderr,
            )
        return self._parse_json(proc)
