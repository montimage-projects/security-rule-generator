"""The `secrulegen` command. It uses only the public API of the `secrulegen` package."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
import time
from collections.abc import Iterable, Sequence
from typing import Any, NoReturn

from secrulegen import (
    EXIT_CODES,
    USAGE_EXIT_CODE,
    RuleAgent,
    RunResult,
    SecrulegenError,
    StepEvent,
    UsageError,
    __version__,
    doctor_exit_code,
    run_evals,
)

DEFAULT_EVAL_SKILLS = ("mmt-rule-generator", "mmt-rule-review")
_EXIT_CODE_HELP = ", ".join(f"{code} {status}" for status, code in EXIT_CODES.items())


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(
            USAGE_EXIT_CODE,
            f"error: {message}\nhint: run '{self.prog} --help' for the options\n",
        )


def _add_skills_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--skills",
        metavar="DIR",
        help="skills directory (default: $SECRULEGEN_SKILLS_DIR, /skills, the source checkout, the packaged copy)",
    )
    parser.add_argument(
        "--extra-skills",
        metavar="DIR",
        action="append",
        default=[],
        help="another skill folder, or a directory of skill folders (repeatable)",
    )


def _add_run_options(
    parser: argparse.ArgumentParser, *, several_models: bool = False
) -> None:
    parser.add_argument(
        "--checkout",
        metavar="PATH",
        help="mmt-security checkout (default: $SECRULEGEN_CHECKOUT, then the current directory)",
    )
    if several_models:
        parser.add_argument(
            "--model",
            metavar="PROVIDER:MODEL",
            action="append",
            default=[],
            help="model to evaluate, e.g. anthropic:<model>, ollama:<tag> (repeatable, at least one)",
        )
    else:
        parser.add_argument(
            "--model",
            metavar="PROVIDER:MODEL",
            help="model to use, e.g. anthropic:<model>, ollama:<tag>, openai:<served-name> (default: $SECRULEGEN_MODEL)",
        )
    parser.add_argument(
        "--base-url",
        metavar="URL",
        help="endpoint of an OpenAI-compatible server (vLLM) or of Ollama (default: $SECRULEGEN_BASE_URL, $OLLAMA_HOST for ollama)",
    )
    parser.add_argument(
        "--api-key-file",
        metavar="FILE",
        help="read the provider API key from this file instead of the environment (default: $SECRULEGEN_API_KEY_FILE)",
    )
    parser.add_argument(
        "--num-ctx",
        metavar="TOKENS",
        type=int,
        help="Ollama context window (default: $SECRULEGEN_NUM_CTX, then 32768)",
    )
    parser.add_argument(
        "--context-window",
        metavar="TOKENS",
        type=int,
        help="context window of an OpenAI-compatible model (default: $SECRULEGEN_CONTEXT_WINDOW)",
    )
    parser.add_argument(
        "--max-tokens",
        metavar="TOKENS",
        type=int,
        help="output tokens of one model call (default: $SECRULEGEN_MAX_TOKENS, then 32768 for Ollama and OpenAI-compatible models, or a quarter of --context-window when smaller; the provider's default otherwise)",
    )
    parser.add_argument(
        "--request-timeout",
        metavar="SECONDS",
        type=int,
        help="time limit of one model call (default: $SECRULEGEN_REQUEST_TIMEOUT, then 900 per attempt for OpenAI-compatible models, 1800 between chunks for Ollama; the provider's default otherwise)",
    )
    parser.add_argument(
        "--env",
        metavar="NAME",
        action="append",
        default=[],
        help="pass this environment variable to the agent shell (repeatable; keys and tokens are refused)",
    )
    parser.add_argument(
        "--shell-timeout",
        metavar="SECONDS",
        type=int,
        help="time limit of one shell command (default: 1800)",
    )
    _add_skills_options(parser)


def _agent_options(args: argparse.Namespace) -> dict[str, Any]:
    options: dict[str, Any] = {
        "skills_dir": args.skills,
        "extra_skills": args.extra_skills,
        "base_url": args.base_url,
        "api_key_file": args.api_key_file,
        "num_ctx": args.num_ctx,
        "context_window": args.context_window,
        "max_tokens": args.max_tokens,
        "request_timeout": args.request_timeout,
        "shell_env": args.env,
    }
    if args.shell_timeout is not None:
        options["shell_timeout"] = args.shell_timeout
    return options


def _progress(event: StepEvent) -> None:
    """Progress lines go to stderr, and only when a person is watching."""
    if not sys.stderr.isatty():
        return
    if event.type == "step":
        result = event.data.get("result")
        print(
            f"step {event.step} {event.name or ''}{f': {result}' if result else ''}",
            file=sys.stderr,
        )
    elif event.type == "command":
        print(f"  $ {str(event.data['command'])[:160]}", file=sys.stderr)
    elif event.type == "test_result":
        print(f"  {event.data['status']} {event.data['check']}", file=sys.stderr)
    elif event.type == "nudge":
        why = (
            "model turn cut at max_tokens"
            if event.data["reason"] == "max_tokens"
            else "empty model turn"
        )
        print(
            f"  ({why}: asked to continue, {event.data['count']}/{event.data['limit']})",
            file=sys.stderr,
        )
    elif event.type == "model_limit":
        if event.data["reason"] == "timeout":
            print(
                f"  (model call timed out, request_timeout={event.data['request_timeout']})",
                file=sys.stderr,
            )
        else:
            print(
                f"  (model reply cut at max_tokens={event.data['max_tokens']})",
                file=sys.stderr,
            )


def _print_result(result: RunResult, as_json: bool, model: str | None = None) -> None:
    if as_json:
        print(result.to_json())
        return
    print(f"status:    {result.status}")
    if result.checked_status:
        failed = [
            f"{check['name']} ({check['detail']})"
            for check in result.checks
            if check["passed"] is False
        ]
        print(
            f"checked:   {result.checked_status}"
            + (f", failed: {'; '.join(failed)}" if failed else "")
        )
    for label, value in (
        ("reason", result.reason),
        ("report", result.report_path),
        ("rules", ", ".join(result.rules) or None),
        ("evidence", ", ".join(result.evidence) or None),
        ("questions", result.questions_path),
        ("work dir", result.work_dir),
        ("thread id", result.thread_id),
    ):
        if value:
            print(f"{label + ':':<10} {value}")
    if result.status == "WAITING":
        # The model name only: a key comes from the environment or --api-key-file, never from this line.
        model_option = f" --model {shlex.quote(model)}" if model else ""
        print(
            f"resume with: secrulegen resume --work {result.work_dir}{model_option} --answer '<answer>'"
        )


def _ask_terminal(result: RunResult) -> str | None:
    """Show the pending question on stderr and read the answer from stdin. None when stdin is closed."""
    question = result.question or {}
    print(f"\n{question.get('question', '')}", file=sys.stderr)
    if question.get("recommended_answer"):
        print(f"(recommended: {question['recommended_answer']})", file=sys.stderr)
    print("> ", end="", file=sys.stderr, flush=True)
    line = sys.stdin.readline()
    return line.strip() if line else None


def _finish(
    agent: RuleAgent,
    events: Iterable[StepEvent],
    as_json: bool,
    model: str | None = None,
) -> int:
    for event in events:
        _progress(event)
    result = agent.result
    while result.status == "WAITING":
        answer = _ask_terminal(result)
        if answer is None:
            break
        for event in agent.stream_resume(answer):
            _progress(event)
        result = agent.result
    _print_result(result, as_json, model)
    return result.exit_code


def _cmd_run(args: argparse.Namespace) -> int:
    interactive = args.interactive or (
        not args.unattended and not args.json and sys.stdin.isatty()
    )
    with RuleAgent(
        args.model,
        checkout=args.checkout,
        work_dir=args.work,
        mode="interactive" if interactive else "unattended",
        thread_id=args.thread_id,
        **_agent_options(args),
    ) as agent:
        return _finish(
            agent, agent.stream(args.skill, args.input), args.json, args.model
        )


def _cmd_resume(args: argparse.Namespace) -> int:
    with RuleAgent(
        args.model,
        checkout=args.checkout,
        work_dir=args.work,
        mode="interactive",
        **_agent_options(args),
    ) as agent:
        return _finish(agent, agent.stream_resume(args.answer), args.json, args.model)


def _cmd_list(args: argparse.Namespace) -> int:
    skills = RuleAgent(
        skills_dir=args.skills, extra_skills=args.extra_skills
    ).list_skills()
    if args.json:
        print(
            json.dumps(
                [skill.to_dict() for skill in skills], indent=2, ensure_ascii=False
            )
        )
        return 0
    width = max(len(skill.name) for skill in skills)
    for skill in skills:
        print(f"{skill.name:<{width}}  {skill.version:<8}  {skill.description}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks = RuleAgent(
        checkout=args.checkout, work_dir=args.work, skills_dir=args.skills
    ).doctor()
    code = doctor_exit_code(checks)
    if args.json:
        print(
            json.dumps(
                {"exit_code": code, "checks": [check.to_dict() for check in checks]},
                indent=2,
            )
        )
        return code
    for check in checks:
        state = (
            "ok"
            if check.ok
            else {
                "required": "MISSING",
                "degraded": "DEGRADED",
                "optional": "missing (optional)",
            }[check.level]
        )
        print(f"{state:<18} {check.name}: {check.detail}")
        if check.hint:
            print(f"{'':<18} hint: {check.hint}")
    return code


def _cmd_preflight(args: argparse.Namespace) -> int:
    RuleAgent(
        args.model,
        **{
            k: v
            for k, v in _agent_options(args).items()
            if k
            in {
                "base_url",
                "api_key_file",
                "num_ctx",
                "context_window",
                "max_tokens",
                "request_timeout",
            }
        },
    ).preflight()
    print("ok: the model answered a tool call")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    report = run_evals(
        args.skill or DEFAULT_EVAL_SKILLS,
        args.model,
        checkout=args.checkout or ".",
        out_dir=args.out or f"eval-results/{time.strftime('%Y%m%d-%H%M%S')}",
        **_agent_options(args),
    )
    if args.json:
        print(report.json_path.read_text(encoding="utf-8"))
    else:
        print(report.markdown_path.read_text(encoding="utf-8"))
        print(f"results: {report.markdown_path}")
    return 1 if report.failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="secrulegen",
        description="Run the rule-generation skills headless with any LLM provider.",
        epilog=f"Exit codes of run and resume: {_EXIT_CODE_HELP}, {USAGE_EXIT_CODE} usage error.",
    )
    parser.add_argument(
        "--version", action="version", version=f"secrulegen {__version__}"
    )
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=_Parser
    )

    run = commands.add_parser(
        "run",
        help="run a skill on an input",
        description="Run a skill on an input and report the result.",
    )
    run.add_argument("skill", help="skill name, as 'secrulegen list' shows it")
    run.add_argument(
        "input", help="the skill's input: an attack description, a CVE or an ATT&CK id"
    )
    run.add_argument(
        "--work",
        metavar="DIR",
        help="work dir of the run, exported as $WORK (default: $SECRULEGEN_WORK, then a new directory under the user cache)",
    )
    mode = run.add_mutually_exclusive_group()
    mode.add_argument(
        "--unattended",
        action="store_true",
        help="never ask: log questions to $WORK/questions.md; never push, open a PR or file an issue (default with --json or without a terminal)",
    )
    mode.add_argument(
        "--interactive",
        action="store_true",
        help="ask each question and approval on the terminal (default on a terminal)",
    )
    run.add_argument(
        "--thread-id",
        metavar="ID",
        help="LangGraph thread id of the run (default: a new one)",
    )
    run.add_argument(
        "--json", action="store_true", help="print the result as JSON on stdout"
    )
    _add_run_options(run)
    run.set_defaults(handler=_cmd_run)

    resume = commands.add_parser(
        "resume",
        help="answer a waiting run and continue it",
        description="Answer the question a WAITING run stopped at, and continue the run.",
    )
    resume.add_argument(
        "--work", metavar="DIR", required=True, help="work dir of the waiting run"
    )
    resume.add_argument(
        "--answer",
        metavar="TEXT",
        required=True,
        help="the answer to the pending question",
    )
    resume.add_argument(
        "--json", action="store_true", help="print the result as JSON on stdout"
    )
    _add_run_options(resume)
    resume.set_defaults(handler=_cmd_resume)

    listing = commands.add_parser(
        "list",
        help="list the skills",
        description="List the skills found: name, version, description.",
    )
    listing.add_argument("--json", action="store_true", help="print the list as JSON")
    _add_skills_options(listing)
    listing.set_defaults(handler=_cmd_list)

    doctor = commands.add_parser(
        "doctor",
        help="check the environment",
        description="Check what the skills need. Exit code: 0 all present, 1 a required dependency is missing, 2 runs work but end at most PARTIAL.",
    )
    doctor.add_argument(
        "--checkout",
        metavar="PATH",
        help="mmt-security checkout (default: $SECRULEGEN_CHECKOUT, then the current directory)",
    )
    doctor.add_argument(
        "--work", metavar="DIR", help="work dir to check against the container mounts"
    )
    doctor.add_argument("--skills", metavar="DIR", help="skills directory")
    doctor.add_argument("--json", action="store_true", help="print the checks as JSON")
    doctor.set_defaults(handler=_cmd_doctor)

    preflight = commands.add_parser(
        "preflight",
        help="check that the model answers a tool call",
        description="Send one turn to the model and require a tool call back.",
    )
    _add_run_options(preflight)
    preflight.set_defaults(handler=_cmd_preflight)

    evaluate = commands.add_parser(
        "eval",
        help="run the skills' evals per model",
        description="Run each skill's evals/evals.json with each model and write results.md and results.json. Exit code 1 when a case fails.",
    )
    evaluate.add_argument(
        "--skill",
        metavar="NAME",
        action="append",
        help=f"skill to evaluate (repeatable; default: {', '.join(DEFAULT_EVAL_SKILLS)})",
    )
    evaluate.add_argument(
        "--out",
        metavar="DIR",
        help="directory of the results (default: eval-results/<timestamp>)",
    )
    evaluate.add_argument(
        "--json", action="store_true", help="print results.json instead of the table"
    )
    _add_run_options(evaluate, several_models=True)
    evaluate.set_defaults(handler=_cmd_eval)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except UsageError as exc:
        code = USAGE_EXIT_CODE
        error: SecrulegenError = exc
    except SecrulegenError as exc:
        code = EXIT_CODES["ERROR"]
        error = exc
    print(f"error: {error}", file=sys.stderr)
    if error.hint:
        print(f"hint: {error.hint}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
