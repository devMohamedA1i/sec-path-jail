import zipfile

import pytest

from sec_path_jail import PathJailError, audit_archive, resolve_within, safe_extract_zip
from sec_path_jail.cli import main


def test_resolve_blocks():
    with pytest.raises(PathJailError):
        resolve_within("/tmp/jail", "../escape.txt")
    with pytest.raises(PathJailError):
        resolve_within("/tmp/jail", "a\x00b")


def test_zip_slip_blocked(tmp_path):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "x")
    with pytest.raises(PathJailError):
        safe_extract_zip(archive, tmp_path / "out")
    assert audit_archive(archive)


def test_zip_safe_extract(tmp_path):
    archive = tmp_path / "good.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("docs/a.txt", "hello")
    extracted = safe_extract_zip(archive, tmp_path / "out")
    assert extracted == ["docs/a.txt"]
    assert (tmp_path / "out" / "docs" / "a.txt").read_text() == "hello"


def test_cli_audit(tmp_path, capsys):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../evil.txt", "x")
    assert main(["audit", str(archive), "--json"]) == 1
    assert "unsafe zip member" in capsys.readouterr().out
