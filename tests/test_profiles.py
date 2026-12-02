"""Config layering and profile selection."""

import argparse

import pytest

from sbxctl import cli, config


def root(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    return config.load(path)


CFG = '''
default_profile = "work"
[defaults.tailscale]
tailnet = "example.ts.net"
[defaults.models]
anthropic_base_url = "https://gateway:8318"
[defaults.sandbox]
cpu = 2.0
[profiles.work.modal]
profile = "acme"
[profiles.work.tailscale]
hostname_prefix = "sbx-"
tag = "tag:work-sandbox"
[profiles.personal.modal]
profile = "personal-modal"
[profiles.personal.models]
anthropic_base_url = "https://elsewhere:8318"
[profiles.personal.sandbox]
memory = 16384
'''


def test_layering_and_derived_defaults(tmp_path):
    r = root(tmp_path, CFG)
    work, personal = config.resolve(r, "work"), config.resolve(r, "personal")
    assert work["models"]["anthropic_base_url"] == "https://gateway:8318"      # [defaults]
    assert personal["models"]["anthropic_base_url"] == "https://elsewhere:8318"   # profile override
    assert personal["sandbox"]["cpu"] == 2.0 and personal["sandbox"]["memory"] == 16384  # both layers
    assert work["sandbox"]["memory"] == 8192                                # built-in default
    assert personal["tailscale"]["tag"] == "tag:personal-sandbox"                      # derived
    assert config.hostname(personal, "api") == "personal-api"
    assert config.hostname(work, "t2") == "sbx-t2"                          # explicit, kept
    assert config.ca_cert_path(personal).parts[-3:] == ("profiles", "personal", "edge-ca.crt")


def test_profiles_do_not_leak_into_each_other(tmp_path):
    r = root(tmp_path, CFG)
    a = config.resolve(r, "personal")
    a["models"]["anthropic_base_url"] = "mutated"
    assert config.resolve(r, "work")["models"]["anthropic_base_url"] == "https://gateway:8318"


def test_unknown_profile_and_missing_modal_profile(tmp_path):
    r = root(tmp_path, CFG + '\n[profiles.empty.git]\nemail = "x"\n')
    with pytest.raises(SystemExit, match="unknown profile"):
        config.resolve(r, "nope")
    with pytest.raises(SystemExit, match="needs"):
        config.resolve(r, "empty")


def test_tailnet_is_required(tmp_path):
    r = root(tmp_path, '[profiles.solo.modal]\nprofile = "m"\n')
    with pytest.raises(SystemExit, match="needs a tailnet"):
        config.resolve(r, "solo")


def test_pick_profile(tmp_path, monkeypatch):
    r = root(tmp_path, CFG)

    class FakeStore:
        def get(self, name):
            return argparse.Namespace(profile="work") if name == "t2" else None

    monkeypatch.setattr(cli, "Store", FakeStore)
    ns = lambda **kw: argparse.Namespace(**{"command": "up", "profile": None, **kw})  # noqa: E731
    assert cli.pick_profile(r, ns(name="t2")) == "work"                  # workspace's own
    assert cli.pick_profile(r, ns(name="new", profile="personal")) == "personal"        # --profile
    assert cli.pick_profile(r, ns(name="new")) == "work"                 # default_profile
    with pytest.raises(SystemExit, match="belongs to profile work"):
        cli.pick_profile(r, ns(name="t2", profile="personal"))


def test_docker_implies_vm_runtime(tmp_path):
    base = '[defaults.tailscale]\ntailnet = "example.ts.net"\n[profiles.a.modal]\nprofile = "m"\n'
    plain = config.resolve(root(tmp_path, base), "a")
    assert plain["sandbox"]["runtime"] == "" and plain["sandbox"]["docker"] is False
    docker = config.resolve(root(tmp_path, base + "[profiles.a.sandbox]\ndocker = true\n"), "a")
    assert docker["sandbox"]["runtime"] == "vm"
    with pytest.raises(SystemExit, match='needs runtime = "vm"'):
        config.resolve(root(tmp_path, base + '[profiles.a.sandbox]\ndocker = true\nruntime = "gvisor"\n'), "a")


def test_repo_panes_and_setup_script(tmp_path):
    base = '[defaults.tailscale]\ntailnet = "example.ts.net"\n[profiles.a.modal]\nprofile = "m"\n'
    cfg = config.resolve(root(tmp_path, base + '[profiles.a.repo.app]\npanes = [{ label = "dev", command = " ./dev.sh " }]\n'), "a")
    assert config.repo_panes(cfg, "app") == [{"label": "dev", "command": "./dev.sh"}]
    assert config.repo_panes(cfg, "other") == []
    assert config.repo_setup_script_path(cfg, "app").parts[-5:] == ("profiles", "a", "repos", "app", "setup.sh")
    for bad in ('{ label = "has space", command = "x" }', '{ label = "dev", command = "" }', '{ command = "x" }'):
        with pytest.raises(SystemExit, match="panes need a label"):
            config.resolve(root(tmp_path, base + f"[profiles.a.repo.app]\npanes = [{bad}]\n"), "a")
