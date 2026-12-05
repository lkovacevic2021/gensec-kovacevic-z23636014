"""Shared, bounded AST source scanner for local CryptoGuard tools."""

from __future__ import annotations

import ast
import os
import stat
from collections.abc import Iterator
from pathlib import Path

from credential_server import (
    MAX_FILE_SIZE,
    MAX_FILES_SCANNED,
    SKIP_DIRECTORY_NAMES,
    _is_symlink_or_junction,
    _resolve_authorized_directory,
    _resolve_scan_directory,
)


def import_aliases(tree: ast.AST) -> tuple[dict[str, str], dict[str, str]]:
    """Map imported module and symbol aliases to their fully qualified names."""
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                module_aliases[local_name] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name != "*":
                    symbol_aliases[alias.asname or alias.name] = (
                        f"{node.module}.{alias.name}"
                    )
    return module_aliases, symbol_aliases


def resolve_imported_name(
    node: ast.AST,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
) -> str:
    """Resolve a name or attribute using import aliases collected from an AST."""
    if isinstance(node, ast.Name):
        return symbol_aliases.get(
            node.id,
            module_aliases.get(node.id, node.id),
        )
    if isinstance(node, ast.Attribute):
        return f"{resolve_imported_name(node.value, module_aliases, symbol_aliases)}.{node.attr}"
    return ""


def iter_authorized_python_sources(
    project_directory: str,
    skipped_files: list[dict[str, str]],
    *,
    max_files: int = MAX_FILES_SCANNED,
    max_file_size: int = MAX_FILE_SIZE,
) -> Iterator[tuple[str, ast.Module]]:
    """Yield parsed Python files under the authorized root, recording files skipped."""
    authorized_root = _resolve_authorized_directory()
    scan_directory = _resolve_scan_directory(project_directory, authorized_root)

    def record_skip(path: Path, reason: str) -> None:
        try:
            filename = path.relative_to(authorized_root).as_posix()
        except ValueError:
            filename = "."
        skipped_files.append({"filename": filename, "reason": reason})

    pending_directories = [scan_directory]
    files_scanned = 0
    while pending_directories:
        directory = pending_directories.pop()
        try:
            if _is_symlink_or_junction(directory):
                record_skip(directory, "Symbolic links and junctions are not scanned.")
                continue
            directory.resolve(strict=True).relative_to(authorized_root)
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    try:
                        if _is_symlink_or_junction(path):
                            record_skip(path, "Symbolic links and junctions are not scanned.")
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.lower() not in SKIP_DIRECTORY_NAMES:
                                pending_directories.append(path)
                            continue
                        if not entry.is_file(follow_symlinks=False) or path.suffix.lower() != ".py":
                            continue
                        if files_scanned >= max_files:
                            record_skip(path, "Python file scan limit reached.")
                            return
                        files_scanned += 1

                        if _is_symlink_or_junction(path):
                            record_skip(path, "Symbolic links and junctions are not scanned.")
                            continue
                        resolved_path = path.resolve(strict=True)
                        resolved_path.relative_to(authorized_root)
                        file_stat = resolved_path.stat()
                        if not stat.S_ISREG(file_stat.st_mode):
                            record_skip(path, "Non-regular files are not scanned.")
                            continue
                        if file_stat.st_size > max_file_size:
                            record_skip(
                                path,
                                f"File exceeds the {max_file_size}-byte size limit.",
                            )
                            continue
                        with resolved_path.open("rb") as source_file:
                            contents = source_file.read(max_file_size + 1)
                        if len(contents) > max_file_size:
                            record_skip(
                                path,
                                f"File exceeds the {max_file_size}-byte size limit.",
                            )
                            continue
                        if b"\x00" in contents:
                            record_skip(path, "Binary files are not scanned.")
                            continue
                        try:
                            source = contents.decode("utf-8-sig")
                            tree = ast.parse(source, filename=path.name)
                        except (UnicodeDecodeError, SyntaxError, RecursionError):
                            record_skip(path, "Python source could not be decoded or parsed.")
                            continue

                        filename = resolved_path.relative_to(authorized_root).as_posix()
                        yield filename, tree
                    except (OSError, RuntimeError, ValueError):
                        record_skip(
                            path,
                            "File is inaccessible or outside the authorized directory.",
                        )
        except (OSError, RuntimeError, ValueError):
            record_skip(
                directory,
                "Directory is inaccessible or outside the authorized directory.",
            )
