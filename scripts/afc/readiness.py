"""Offline-only readiness projection. Accepts metadata, never raw TPV or coordinates."""

from dataclasses import dataclass, field
from enum import Enum, auto


class LocationState(Enum):
    INVALID = auto()
    NO_FIX = auto()
    STABLE_3D = auto()


@dataclass(frozen=True)
class FixMetadata:
    """Trusted observer output in one monotonic clock domain.

    The observer vets the original fix epoch and increments generation on
    source/session or location change. No field comes directly from a TPV
    record. Confidence needs independent evidence supplied by that observer.
    """

    generation: int
    fix_monotonic_ns: int
    state: LocationState
    source_verified: bool
    confidence_verified: bool


@dataclass(frozen=True)
class Readiness:
    reason: str
    metadata_ready: bool = False
    may_transmit: bool = field(default=False, init=False)


def assess(
    fix: FixMetadata | None, *, generation: int, now_ns: int, max_age_ns: int
) -> Readiness:
    """Evaluate the latest observation; callers discard it on disconnect."""

    if fix is None:
        return Readiness("missing")
    if fix.source_verified is not True:
        return Readiness("unverified-source")
    if fix.state is not LocationState.STABLE_3D:
        return Readiness("no-fix" if fix.state is LocationState.NO_FIX else "invalid")
    if any(type(value) is not int or value < 0 for value in (
        generation, fix.generation, now_ns, fix.fix_monotonic_ns, max_age_ns
    )) or max_age_ns == 0:
        return Readiness("invalid-metadata")
    if fix.generation != generation:
        return Readiness("location-or-session-changed")
    age_ns = now_ns - fix.fix_monotonic_ns
    if age_ns < 0:
        return Readiness("future")
    if age_ns >= max_age_ns:
        return Readiness("stale")
    if fix.confidence_verified is not True:
        return Readiness("unverified-confidence")
    return Readiness("offline-metadata-ready", metadata_ready=True)
