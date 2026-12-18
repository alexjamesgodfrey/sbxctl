"""The edge's swap of the maker's GitHub placeholder for their token (plugins/github); anyone
else's placeholder finds no token here (a sandbox acts as its maker only)."""

import base64
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))


def load(monkeypatch, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    import edge

    return importlib.reload(edge)


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def test_only_github_domains_are_swapped(monkeypatch):
    edge = load(monkeypatch, {"SBX_GITHUB_DOMAINS": "github.com,githubusercontent.com"})
    assert edge.on_github("api.github.com")
    assert edge.on_github("objects.githubusercontent.com")
    assert not edge.on_github("github.com.evil.example")
    assert not edge.on_github("sts.amazonaws.com")


def test_a_placeholder_becomes_that_persons_token(monkeypatch):
    edge = load(monkeypatch, {"SBX_GH_TOKEN_ALICE": "tok-a", "SBX_GH_LOGIN_ALICE": "alice-gh", "SBX_GH_TOKEN_BOB_2": "tok-b"})
    header, person = edge.github_auth(basic("x-access-token", "sbx-gh-alice"))
    assert person == "alice"
    assert header == basic("alice-gh", "tok-a")
    assert edge.github_auth("Bearer sbx-gh-bob-2") == ("Bearer tok-b", "bob-2")
    assert edge.github_auth("token sbx-gh-alice") == ("token tok-a", "alice")


def test_real_credentials_pass_untouched(monkeypatch):
    edge = load(monkeypatch, {"SBX_GH_TOKEN_ALICE": "tok-a"})
    assert edge.github_auth("Bearer ghp_realtoken") == (None, None)
    assert edge.github_auth(basic("someone", "ghp_real")) == (None, None)
    assert edge.github_auth("Bearer sbx-gh-alice-and-more junk") == (None, None)


def test_a_missing_token_is_said_by_name(monkeypatch):
    edge = load(monkeypatch, {})
    monkeypatch.delenv("SBX_GH_TOKEN_CAROL", raising=False)
    assert edge.github_auth("Bearer sbx-gh-carol") == (None, "carol")


def test_a_visitor_has_no_token_here_and_is_told_why(monkeypatch):
    # Only the maker's token is in the edge's environment: a visitor's placeholder finds none, and
    # the edge refuses it saying a sandbox acts as its maker only.
    edge = load(monkeypatch, {"SBX_GH_TOKEN_ALICE": "tok-a"})
    monkeypatch.delenv("SBX_GH_TOKEN_BO", raising=False)
    assert edge.github_auth("Bearer sbx-gh-bo") == (None, "bo")
    assert "use a sandbox of your own" in edge.NOT_YOUR_SANDBOX
