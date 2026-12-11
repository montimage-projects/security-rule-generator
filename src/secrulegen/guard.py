"""The shell backend of a run: an allow-listed environment and a gate on push, pull-request and issue commands.

The gate sits in the backend, below every agent and subagent, so it does not depend on the model.
Matching shell text is best effort: an alias, a script file or an encoded command gets past it.
The container image therefore ships no push credentials and an unauthenticated `gh`.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
from collections.abc import Iterable, Mapping
from pathlib import Path

from deepagents.backends import LocalShellBackend
from deepagents.backends.protocol import ExecuteResponse

from .errors import UsageError
from .hitl import Answerer, Question, is_yes

DEFAULT_SHELL_TIMEOUT = 1800
"""Seconds one shell command may run. The skills' regression and lab scripts run for minutes."""

BLOCKED_EXIT_CODE = 126

ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "MMT_DPI_DIR",
    "CYBERLAB_DIR",
    "CYBERLAB_TIMEOUT",
    "LD_LIBRARY_PATH",
    "MMT_IMAGE",
    "MRG",
    "SRG",
    "SNORT_IMAGE",
    "SURICATA_IMAGE",
    "SURICATA_RULES_REPO",
    "DOCKER_HOST",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)
"""Variables copied from the caller's environment into the agent shell, when set."""

ENV_DENY_PATTERNS = (
    "*_API_KEY",
    "*_TOKEN",
    "*_SECRET",
    "GH_*",
    "GITHUB_*",
    "ANTHROPIC_*",
    "OPENAI_*",
    "TAVILY_*",
)
"""Names that never enter the agent shell, even when asked for with `shell_env`."""

_SHELL_LAUNCHERS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "eval", "su", "ssh", "xargs", "watch"}
)
_GIT_VALUE_OPTIONS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}
)
_GIT_GATED = frozenset({"push", "send-pack"})
_GH_GATED_GROUPS = frozenset(
    {"pr", "issue", "release", "repo", "gist", "workflow", "label", "secret"}
)
_GH_READ_ONLY = frozenset({"list", "view", "status", "diff", "checks", "clone"})
_GH_CLONE_WRITES = frozenset({"label"})
"""Groups whose `clone` writes to a repository on GitHub instead of reading one."""
_CONTINUATION = re.compile(r"\\\r?\n")
_GH_API_WRITE_FLAGS = frozenset({"-f", "-F", "--field", "--raw-field", "--input"})
_SEPARATORS = re.compile(r"^[;&|()<>]+$")


def is_denied_env_name(name: str) -> bool:
    """True when `name` matches a secret-bearing pattern (case-insensitive)."""
    return any(
        fnmatch.fnmatchcase(name.upper(), pattern) for pattern in ENV_DENY_PATTERNS
    )


def build_shell_env(
    *,
    checkout: Path,
    work_dir: Path,
    extra_names: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build the agent shell environment: the allow-list, `extra_names`, and the run's own paths."""
    source = os.environ if environ is None else environ
    denied = sorted(name for name in extra_names if is_denied_env_name(name))
    if denied:
        raise UsageError(
            f"shell_env names a secret-bearing variable: {', '.join(denied)}",
            hint="provider keys and tokens never enter the agent shell; remove the name",
        )
    env = {
        name: source[name] for name in (*ENV_ALLOWLIST, *extra_names) if name in source
    }
    env.setdefault("PATH", os.defpath)
    env.setdefault("HOME", str(work_dir))
    # The runner owns the work dir: the skills' Step 0 line then resolves under it.
    env["WORK"] = str(work_dir)
    env["XDG_CACHE_HOME"] = str(work_dir)
    env["MMT_SEC_REPO"] = str(checkout)
    return env


def _tokens(command: str) -> list[str]:
    # The shell joins a backslash-newline before it reads words: do the same.
    command = _CONTINUATION.sub("", command)
    lexer = shlex.shlex(command.replace("`", " ; "), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    # shlex drops the rest of the line after any "#", the shell only after one that starts a word.
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:
        # Unbalanced quotes: still look at the words.
        words = re.split(r"[\s;&|()<>'\"]+", command)
    return [word for word in words if word]


def _git_subcommand(args: list[str]) -> str | None:
    index = 0
    while index < len(args):
        word = args[index]
        if word in _GIT_VALUE_OPTIONS:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return word
    return None


def _gh_gate(args: list[str]) -> str | None:
    words = [word for word in args if not word.startswith("-")]
    if not words:
        return None
    if words[0] == "api":
        method = next(
            (
                args[i + 1]
                for i, word in enumerate(args[:-1])
                if word in {"-X", "--method"}
            ),
            None,
        )
        inline = next(
            (word.split("=", 1)[1] for word in args if word.startswith("--method=")),
            None,
        )
        attached = next(
            (word[2:] for word in args if word.startswith("-X") and len(word) > 2), None
        )
        method = method or inline or attached
        if method is not None:
            return None if method.upper() == "GET" else "gh api (write)"
        return (
            "gh api (write)"
            if any(word in _GH_API_WRITE_FLAGS for word in args)
            else None
        )
    if (
        words[0] in _GH_GATED_GROUPS
        and len(words) > 1
        and (
            words[1] not in _GH_READ_ONLY
            or (words[1] == "clone" and words[0] in _GH_CLONE_WRITES)
        )
    ):
        return f"gh {words[0]} {words[1]}"
    return None


def _segment_gate(segment: list[str]) -> str | None:
    for index, word in enumerate(segment):
        program = os.path.basename(word)
        if program == "git":
            args = segment[index + 1 :]
            subcommand = _git_subcommand(args)
            if subcommand in _GIT_GATED:
                return "git push"
            if subcommand == "subtree" and "push" in args[args.index("subtree") + 1 :]:
                return "git subtree push"
        if program == "gh":
            kind = _gh_gate(segment[index + 1 :])
            if kind:
                return kind
    return None


def gated_command(command: str) -> str | None:
    """Name the push, pull-request or issue action in `command`, or return None.

    Covers `git push` with options before the subcommand (`git -C x push`), a wrapped
    command (`env X=1 git push`), a shell string (`sh -c 'git push'`), a command
    substitution, a backslash-newline continuation, `git subtree push`, and the writing
    forms of `gh pr`, `gh issue`, `gh release`, `gh repo`, `gh gist`, `gh workflow`,
    `gh label`, `gh secret` and `gh api`.
    """
    segment: list[str] = []
    segments = [segment]
    for token in _tokens(command):
        if _SEPARATORS.match(token):
            segment = []
            segments.append(segment)
        else:
            segment.append(token)
    for words in segments:
        kind = _segment_gate(words)
        if kind:
            return kind
        launches_shell = any(
            os.path.basename(word) in _SHELL_LAUNCHERS for word in words
        )
        for word in words:
            if (
                word != command
                and (" " in word or "$(" in word)
                and (launches_shell or "$(" in word)
            ):
                kind = gated_command(word.replace("$(", " ; "))
                if kind:
                    return kind
    return None


class GuardedShellBackend(LocalShellBackend):
    """A local shell that refuses push, pull-request and issue commands without an approval.

    Unattended: such a command is never executed. Interactive: it runs only after the
    `on_question` callback or the answer to a LangGraph interrupt says yes for that command.
    """

    def __init__(
        self,
        root_dir: Path,
        *,
        answerer: Answerer,
        env: dict[str, str],
        timeout: int = DEFAULT_SHELL_TIMEOUT,
    ) -> None:
        super().__init__(
            root_dir=root_dir,
            virtual_mode=False,
            timeout=timeout,
            env=env,
            inherit_env=False,
        )
        self._answerer = answerer

    def _refusal(self, command: str) -> ExecuteResponse | None:
        kind = gated_command(command)
        if kind is None:
            return None
        if self._answerer.mode == "unattended":
            reason = (
                "an unattended run never pushes, opens a pull request or files an issue"
            )
        else:
            question = Question(
                text=f"Approve this command ({kind})? Answer yes or no.\n{command}",
                recommended_answer="no",
                kind="approval",
                command=command,
            )
            if is_yes(self._answerer.ask(question)):
                return None
            reason = "the user did not approve it"
        return ExecuteResponse(
            output=f"Error: command not executed ({kind}): {reason}.",
            exit_code=BLOCKED_EXIT_CODE,
            truncated=False,
        )

    def execute(self, command: str, *, timeout: int | None = None) -> ExecuteResponse:
        return self._refusal(command) or super().execute(command, timeout=timeout)

    async def aexecute(
        self, command: str, *, timeout: int | None = None
    ) -> ExecuteResponse:
        return self._refusal(command) or await super().aexecute(
            command, timeout=timeout
        )
