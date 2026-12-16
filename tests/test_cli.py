"""CLI tests for bharatid scan and redact."""
import io
import json

from bharatid.cli import main


def test_cli_scan_stdin_finds_pan_and_exits_1(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("PAN ABCPD1234E"))
    rc = main(["scan", "-"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert len(out) == 1
    assert out[0]["type"] == "pan"


def test_cli_scan_clean_text_exits_0(tmp_path, capsys):
    p = tmp_path / "clean.txt"
    p.write_text("No Indian identifiers in this sentence.", encoding="utf-8")
    rc = main(["scan", str(p)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out == []


def test_cli_redact_file_with_types_subset(tmp_path, capsys):
    p = tmp_path / "sample.txt"
    p.write_text("PAN ABCPD1234E, call +91 98765 43210", encoding="utf-8")
    rc = main(["redact", str(p), "--types", "pan"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[PAN]" in out
    assert "98765 43210" in out
