from conftest import FAKE_GH
from magen import leaks, risk


def test_tool_levels():
    assert risk.tool_level("send_message") == "red"
    assert risk.tool_level("deleteFile") == "red"
    assert risk.tool_level("create_draft") == "yellow"
    assert risk.tool_level("search_threads") == "green"
    assert risk.tool_level("frobnicate") == "unknown"


def test_secret_detection():
    assert leaks.looks_secret("X", FAKE_GH)
    assert leaks.looks_secret("API_KEY", "abcdefgh12345")
    assert not leaks.looks_secret("API_KEY", "${API_KEY}")
    assert not leaks.looks_secret("DEBUG", "true")
    assert not leaks.looks_secret("PATH", "/usr/local/bin")
    assert leaks.find_in_server({"args": ["--token", "abcdefgh12345"]}) == ["args[1]"]
    assert leaks.find_in_server({"args": ["--api-key=abcdefgh12345"]}) == ["args[0]"]
    assert leaks.find_in_server({"headers": {"Authorization": "Bearer abcdefgh12345"}}) == ["headers.Authorization"]
