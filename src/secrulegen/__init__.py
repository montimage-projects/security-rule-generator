"""secrulegen: run the SecRuleGen skills headless, from Python or the command line.

Everything imported here is the public API. It follows semantic versioning.
"""

from __future__ import annotations

from importlib.metadata import version

from .agent import RuleAgent
from .doctor import DoctorCheck, doctor_exit_code
from .errors import ModelPreflightError, SecrulegenError, UsageError
from .evals import EvalCase, EvalOutcome, EvalReport, run_evals
from .events import StepEvent
from .graph import build_graph
from .hitl import Question
from .models import resolve_model
from .result import EXIT_CODES, USAGE_EXIT_CODE, RunResult
from .skills import SkillInfo

__version__ = version("secrulegen")

__all__ = [
    "EXIT_CODES",
    "USAGE_EXIT_CODE",
    "DoctorCheck",
    "EvalCase",
    "EvalOutcome",
    "EvalReport",
    "ModelPreflightError",
    "Question",
    "RuleAgent",
    "RunResult",
    "SecrulegenError",
    "SkillInfo",
    "StepEvent",
    "UsageError",
    "__version__",
    "build_graph",
    "doctor_exit_code",
    "resolve_model",
    "run_evals",
]
