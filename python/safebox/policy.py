"""Policy validation and template helpers backed by the native SafeBox CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PolicyValidationResult:
    ok: bool
    schema_version: str
    policy_id: str
    policy_sha256: str
    migrated_from_legacy: bool
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
