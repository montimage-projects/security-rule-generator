"""web_search failure paths, with the network faked at urllib."""

from __future__ import annotations

import io
import urllib.error
import urllib.request
from typing import Self

import pytest

from secrulegen import webtools
from secrulegen.webtools import web_tools


class _Response(io.BytesIO):
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _search_tool() -> object:
    tools = {tool.name: tool for tool in web_tools({"TAVILY_API_KEY": "placeholder"})}
    return tools["web_search"]


def test_search_reports_an_unreachable_service(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen(request: urllib.request.Request, timeout: float) -> _Response:
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(webtools.urllib.request, "urlopen", urlopen)

    assert _search_tool().invoke({"query": "CVE-2021-44228"}) == (
        "Error: search failed: URLError."
    )


def test_search_reports_a_reply_that_is_not_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        webtools.urllib.request,
        "urlopen",
        lambda request, timeout: _Response(b"<html>"),
    )

    assert _search_tool().invoke({"query": "log4shell"}) == (
        "Error: search failed: JSONDecodeError."
    )


def test_search_says_so_when_nothing_matches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        webtools.urllib.request,
        "urlopen",
        lambda request, timeout: _Response(b'{"results": []}'),
    )

    assert _search_tool().invoke({"query": "nothing"}) == "No results."
