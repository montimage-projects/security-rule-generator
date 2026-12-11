"""The web tools for the research step. The network is faked at urllib."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from email.message import Message
from typing import Self

import pytest

from secrulegen import webtools
from secrulegen.webtools import MAX_FETCH_CHARS, fetch_url, web_tools

KEY = "tvly-0123456789abcdef"


class FakeResponse(io.BytesIO):
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[urllib.request.Request]:
    seen: list[urllib.request.Request] = []
    body = {
        "payload": json.dumps(
            {"results": [{"title": "T", "url": "https://e.org/a", "content": "C"}]}
        ).encode()
    }

    def urlopen(request: urllib.request.Request, timeout: float) -> FakeResponse:
        seen.append(request)
        return FakeResponse(body["payload"])

    monkeypatch.setattr(webtools.urllib.request, "urlopen", urlopen)
    return seen


def test_fetch_returns_the_page_text(requests: list[urllib.request.Request]) -> None:
    assert (
        json.loads(fetch_url("https://example.org/advisory"))["results"][0]["title"]
        == "T"
    )
    assert requests[0].full_url == "https://example.org/advisory"


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "ftp://example.org/x", "example.org", "https://"]
)
def test_fetch_refuses_anything_but_http_urls(
    url: str, requests: list[urllib.request.Request]
) -> None:
    assert (
        fetch_url(url)
        == f"Error: only http and https URLs can be fetched, got '{url}'."
    )
    assert requests == []


def test_fetch_truncates_a_long_page(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        webtools.urllib.request,
        "urlopen",
        lambda request, timeout: FakeResponse(b"a" * (MAX_FETCH_CHARS + 10)),
    )

    text = fetch_url("https://example.org/big")

    assert (
        text == "a" * MAX_FETCH_CHARS + f"\n[truncated at {MAX_FETCH_CHARS} characters]"
    )


def test_fetch_reports_a_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen(request: urllib.request.Request, timeout: float) -> FakeResponse:
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(webtools.urllib.request, "urlopen", urlopen)

    assert fetch_url("https://example.org/x").startswith(
        "Error: could not fetch https://example.org/x:"
    )


def test_search_tool_exists_only_with_a_tavily_key() -> None:
    assert [tool.name for tool in web_tools({})] == ["fetch_url"]
    assert [tool.name for tool in web_tools({"TAVILY_API_KEY": KEY})] == [
        "fetch_url",
        "web_search",
    ]


def test_search_sends_the_key_as_a_header_and_returns_the_results(
    requests: list[urllib.request.Request],
) -> None:
    search = web_tools({"TAVILY_API_KEY": KEY})[1]

    result = search.invoke({"query": "log4shell pcap"})

    assert result == "T\nhttps://e.org/a\nC"
    assert requests[0].full_url == "https://api.tavily.com/search"
    assert requests[0].get_header("Authorization") == f"Bearer {KEY}"
    assert json.loads(requests[0].data or b"{}")["query"] == "log4shell pcap"


def test_a_failed_search_does_not_print_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(request: urllib.request.Request, timeout: float) -> FakeResponse:
        raise urllib.error.HTTPError(
            request.full_url, 401, f"bad key {KEY}", Message(), None
        )

    monkeypatch.setattr(webtools.urllib.request, "urlopen", urlopen)

    result = web_tools({"TAVILY_API_KEY": KEY})[1].invoke({"query": "x"})

    assert result == "Error: search failed with HTTP 401."
