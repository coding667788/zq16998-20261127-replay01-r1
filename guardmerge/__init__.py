"""guardmerge: offline differential verification for synthetic approval DAGs."""

from .analyzer import AnalyzedProgram, analyze_program, witness_assignment
from .loader import load_request_file, parse_case
from .verifier import VerificationEngine


def verify_request(request_object):
    """Parse a request object and run all of its queries in one call."""
    return VerificationEngine.create(parse_case(request_object)).run()

__version__ = "1.0.0"

__all__ = [
    "AnalyzedProgram",
    "VerificationEngine",
    "analyze_program",
    "load_request_file",
    "parse_case",
    "verify_request",
    "witness_assignment",
]
