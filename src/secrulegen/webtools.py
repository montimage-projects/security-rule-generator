"""Web tools for the skills' research step: a fetch tool, and a search tool when a Tavily key is set."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from urllib.parse import urlsplit

from langchain_core.tools import BaseTool, StructuredTool

TAVILY_KEY_ENV = "TAVILY_API_KEY"
TAVILY_URL = "https://api.tavily.com/search"
MAX_FETCH_CHARS = 60_000
FETCH_TIMEOUT = 30
_USER_AGENT = "secrulegen"


def _read(request: urllib.request.Request) -> str:
    with urllib.request.urlopen(
        request, timeout=FETCH_TIMEOUT
    ) as response:  # scheme checked by the callers
        return response.read(MAX_FETCH_CHARS * 4).decode("utf-8", errors="replace")


def fetch_url(url: str) -> str:
    """Fetch a public web page or raw file over HTTP(S) and return its text (truncated when long)."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return f"Error: only http and https URLs can be fetched, got '{url}'."
    try:
        text = _read(urllib.request.Request(url, headers={"User-Agent": _USER_AGENT}))
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return f"Error: could not fetch {url}: {exc}"
    if len(text) > MAX_FETCH_CHARS:
        return text[:MAX_FETCH_CHARS] + f"\n[truncated at {MAX_FETCH_CHARS} characters]"
    return text


def _make_search(api_key: str) -> BaseTool:
    def web_search(query: str) -> str:
        """Search the web and return the top results as title, URL and snippet."""
        request = urllib.request.Request(
            TAVILY_URL,
            data=json.dumps({"query": query, "max_results": 5}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
                "User-Agent": _USER_AGENT,
            },
        )
        try:
            results = json.loads(_read(request)).get("results", [])
        except urllib.error.HTTPError as exc:
            return f"Error: search failed with HTTP {exc.code}."
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            return f"Error: search failed: {type(exc).__name__}."
        if not results:
            return "No results."
        return "\n\n".join(
            f"{r.get('title', '')}\n{r.get('url', '')}\n{r.get('content', '')}"
            for r in results
        )

    return StructuredTool.from_function(web_search)


def web_tools(env: Mapping[str, str] | None = None) -> list[BaseTool]:
    """Return `fetch_url`, plus `web_search` when `$TAVILY_API_KEY` is set."""
    environ = os.environ if env is None else env
    tools: list[BaseTool] = [StructuredTool.from_function(fetch_url)]
    key = environ.get(TAVILY_KEY_ENV)
    if key:
        tools.append(_make_search(key))
    return tools
