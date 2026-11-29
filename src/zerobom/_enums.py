"""Dependency-free core enums shared across CLI and verification models."""

from enum import StrEnum


class SourceTier(StrEnum):
    """Credibility tier assigned to a security advisory source."""

    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    UNKNOWN = "unknown"


class TriageStatus(StrEnum):
    """Lifecycle states of a queued human-triage advisory."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
