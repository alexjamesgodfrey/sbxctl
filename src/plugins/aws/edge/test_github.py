"""The edge's swap of a person's GitHub placeholder for their token (plugins/github)."""

import base64
import importlib
import json
import os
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


def test_a_token_given_at_connect_time_wins(monkeypatch, tmp_path):
    edge = load(monkeypatch, {"SBX_GH_TOKEN_ALICE": "old"})
    people = tmp_path / "people"
    people.mkdir()
    (people / "alice.json").write_text(json.dumps({"token": "new", "login": "alice-gh"}))
    real_open = open

    def redirected(path, *args, **kwargs):
        if str(path).startswith("/run/edge/people/"):
            path = people / os.path.basename(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", redirected)
    assert edge.github_auth("Bearer sbx-gh-alice") == ("Bearer new", "alice")
