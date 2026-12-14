# sec-path-jail

Safe zip/tar archive and file-path resolver blocking zip-slip, traversal, symlink/link members, and NUL bytes.
A Python package for application security and software supply-chain safety that runs locally, with a test suite designed to pass completely offline.

## Problem

Archive extraction is a classic traversal vulnerability. This jail resolves every target inside the destination and rejects link members before writing.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Audit an archive:

```bash
sec-path-jail audit upload.zip --json
```

3. Extract safely:

```bash
sec-path-jail extract upload.zip --destination ./inbox
```

## Architecture

`resolve_within` rejects NUL bytes and any resolved path outside the root. Zip extraction validates each member before writing; tar extraction additionally rejects symlink/hardlink members.

## Usage

```python
from sec_path_jail import resolve_within, safe_extract_zip

print(resolve_within("./inbox", "docs/a.txt"))
```

CLI commands: `audit ARCHIVE [--json]` (exit 1 on issues) and `extract ARCHIVE --destination DIR`.

## License

Apache-2.0. See [LICENSE](LICENSE).
