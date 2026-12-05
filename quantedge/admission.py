"""Fail-closed research freeze and reserved-date guard for supported entry points.

No environment variable, CLI switch or local configuration grants admission.
This is an application boundary, not an operating-system security boundary.
"""
from datetime import date
RESERVED_START=date(2025,2,1)
RESERVED_END=date(2025,12,31)

class AdmissionBlocked(PermissionError):
    pass

def require_open():
    raise AdmissionBlocked("RESEARCH_ADMISSION_BLOCKED: historical inventory incomplete; independent authority absent")

def protect_dates(start,end):
    if type(start) is not date or type(end) is not date or start>end:
        raise ValueError("invalid data range")
    if start<=RESERVED_END and RESERVED_START<=end:
        raise AdmissionBlocked("RESERVED_PERIOD: February–December 2025 is not released")
