"""Safe archive extraction and path resolution."""

from __future__ import annotations

import shutil
import tarfile
import zipfile
from pathlib import Path


class PathJailError(ValueError):
    pass


def resolve_within(root, untrusted_path):
    if "\x00" in str(untrusted_path):
        raise PathJailError("path contains a NUL byte")
    base = Path(root).resolve()
    target = (base / str(untrusted_path)).resolve()
    if target != base and base not in target.parents:
        raise PathJailError(f"path escapes jail: {untrusted_path}")
    return target


def is_within(root, path):
    try:
        resolve_within(root, path)
        return True
    except PathJailError:
        return False


def safe_extract_zip(archive_path, destination):
    dest = Path(destination)
    dest.mkdir(parents=True, exist_ok=True)
    extracted = []
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            target = resolve_within(dest, member.filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as out:
                shutil.copyfileobj(source, out)
            extracted.append(str(target.relative_to(dest.resolve())))
    return extracted


def safe_extract_tar(archive_path, destination):
    dest = Path(destination)
    dest.mkdir(parents=True, exist_ok=True)
    extracted = []
    with tarfile.open(archive_path) as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            if member.issym() or member.islnk():
                raise PathJailError(f"link members are not allowed: {member.name}")
            target = resolve_within(dest, member.name)
            source = archive.extractfile(member)
            if source is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("wb") as out:
                shutil.copyfileobj(source, out)
            extracted.append(str(target.relative_to(dest.resolve())))
    return extracted


def audit_archive(archive_path):
    path = Path(archive_path)
    issues = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if not is_within(".", member.filename) or ".." in Path(member.filename).parts:
                    issues.append(f"unsafe zip member: {member.filename}")
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            for member in archive.getmembers():
                if ".." in Path(member.name).parts:
                    issues.append(f"unsafe tar member: {member.name}")
                if member.issym() or member.islnk():
                    issues.append(f"link member: {member.name}")
    else:
        issues.append("unsupported archive format")
    return issues
