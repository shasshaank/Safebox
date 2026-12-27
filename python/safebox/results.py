"""Typed result models and exceptions for the SafeBox Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class SafeBoxError(Exception):
    """Base error for SafeBox Python wrapper failures."""


class BinaryNotFoundError(SafeBoxError):
    """Raised when the native SafeBox binary cannot be found or executed."""


class InvalidConfigError(SafeBoxError):
    """Raised when caller arguments or policy configuration are invalid."""


class SafeBoxTimeoutError(SafeBoxError):
    """Raised when the native SafeBox subprocess exceeds the caller timeout."""


class ExecutionError(SafeBoxError):
    """Raised when the native SafeBox command fails due to infra/invalid output."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class VerificationFailedError(SafeBoxError):
    """Raised when verification itself completed cleanly but reported failure."""


@dataclass(frozen=True)
class AnalyzeResult:
    ok: bool
    returncode: int
    raw: dict[str, Any]
    baseline_oid: str = ""
    head_oid: str = ""
    changes_count: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    returncode: int
    status: str
    evidence_dir: str
    run_id: str = ""
    workflow_mode: str = "snapshot"
    lifecycle_state: str = ""
    failure_state: str = ""
    baseline_oid: str = ""
    candidate_id: str = ""
    policy_id: str = ""
    policy_sha256: str = ""
    manifest_path: str = ""
    manifest_sha256: str = ""
    signed: bool = False
    bundle_complete: bool = False
    security_enforcement_complete: bool = False
    summary: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WrapResult(VerifyResult):
    agent: dict[str, Any] = field(default_factory=dict)
    egress: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ReviewResult:
    ok: bool
    returncode: int
    evidence_valid: bool
    run_status: str
    signature_status: str
    approved: bool
    raw: dict[str, Any] = field(default_factory=dict)
    text: str = ""


@dataclass(frozen=True)
class ApproveResult:
    ok: bool
    returncode: int
    approval_path: str
    run_id: str = ""
    candidate_id: str = ""
    manifest_sha256: str = ""
    signature_verified: bool = False
    error: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PromoteResult:
    ok: bool
    returncode: int
    failure_state: str
    applied_changes: int
    applied_paths: list[str]
    rolled_back: bool
    error: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifyEvidenceResult:
    ok: bool
    returncode: int
    manifest_valid: bool
    schema_supported: bool
    bundle_complete: bool
    artifacts_valid: bool
    signature_status: str
    errors: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
