"""CLI pipeline assembly tests — nothing is scanned."""

from nexus_cli import build_modules, main


def parse(argv):
    import argparse
    from unittest import mock

    captured = {}

    def fake_build(args):
        captured["args"] = args
        return []

    with mock.patch("nexus_cli.build_modules", side_effect=fake_build):
        main(["--scope", "benchmark/scope.benchmark.yaml", "--target", "juice-shop"] + argv)
    return captured["args"]


def test_default_pipeline_order(monkeypatch):
    monkeypatch.setattr("core.orchestrator.Orchestrator.run", lambda self, t: {})
    args = parse([])
    names = [m.name for m in build_modules(args)]
    assert names == ["recon", "sast", "authz", "finance", "sca", "dast"]
    dast = build_modules(args)[-1]
    assert dast.options["active"] is False


def test_skip_and_active_flags(monkeypatch):
    monkeypatch.setattr("core.orchestrator.Orchestrator.run", lambda self, t: {})
    args = parse(["--skip-module", "recon", "--skip-module", "dast",
                  "--sca-tool", "osv-scanner", "--dast-active"])
    mods = build_modules(args)
    assert [m.name for m in mods] == ["sast", "authz", "finance", "sca"]
    assert mods[3].options["tools"] == ["osv-scanner"]
    assert parse(["--dast-active"]).dast_active is True
