"""Retain bounded public observations from an incomplete root fixture.

This is failure evidence, not a replayable qualification result. Private root
state, journals, approval inputs and arbitrary files are never selected.
"""
from contextlib import ExitStack, contextmanager
import errno
import json
import os
from pathlib import Path
import re
import stat

import continuity_c_root_traffic as traffic
from evidence_io import OwnedFileDescriptorLease, consume_regular_snapshot_at
import rust_sdk_profile as sdk

MAX_LOG_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024


def selected_files(stages):
    sdk.require(0 < len(stages) <= 32 and len(set(stages)) == len(stages)
                and all(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", stage) for stage in stages),
                "invalid root diagnostic stages")
    files = {}
    modes = (*stages, *("traffic-" + stage for stage in traffic.SENDERS),
             "traffic-receive-cut", "traffic-receive-recover")
    for mode in modes:
        for prefix in ("process-", "stack-", "stack-default-", "cut-"):
            files["public/" + prefix + mode] = 8
    files["public/client-language"] = 6
    for stage in (*traffic.STAGES, "reply-next", "reply-cut", "reply-recover"):
        files["public/traffic/peer-process-" + stage] = 8
    for name in ("cut-sender", "cut-receiver"):
        files["public/traffic/" + name] = 8
    # Small process/stack observations take priority over potentially large logs.
    for stage in stages:
        for stream in ("stdout", "stderr"):
            files[f"{stage}.{stream}"] = MAX_LOG_BYTES
    for prefix, modes in (("sender-", traffic.SENDERS), ("peer-", traffic.STAGES),
                          ("root-receive-", ("cut", "recover")),
                          ("peer-reply-", ("next", "cut", "recover"))):
        for mode in modes:
            for stream in ("stdout", "stderr"):
                files[f"traffic/{prefix}{mode}.{stream}"] = MAX_LOG_BYTES
    return files


def _component(value):
    # Directory descriptors supply the authority; a component can never select
    # a parent, an absolute path, an alternate separator or a NUL-terminated name.
    if (type(value) is not str or value in (".", "..")
            or not re.fullmatch(r"[^/\\\x00]{1,255}", value)):
        raise ValueError("invalid root diagnostic path component")
    return value


def _root_parts(path):
    path = Path(path)
    if not path.is_absolute() or path.anchor != "/" or len(path.parts) < 2:
        raise ValueError("root diagnostic directory must be an absolute POSIX path")
    return tuple(_component(part) for part in path.parts[1:])


def _diagnostic_parts(name):
    if not re.fullmatch(r"(?:public/(?:traffic/)?|traffic/)?[a-z][a-z0-9-]*(?:\.(?:stdout|stderr))?", name):
        raise ValueError("invalid root diagnostic path")
    parts = tuple(name.split("/"))
    if parts[:-1] not in ((), ("public",), ("public", "traffic"), ("traffic",)):
        raise ValueError("invalid root diagnostic path")
    return parts


class _Directories:
    """Hold the admitted POSIX directories throughout collection and publication."""

    def __init__(self, stack):
        self.stack = stack
        self.children = {}
        self.identities = []
        self.flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        self.root = self._own(os.open("/", self.flags))

    def _own(self, descriptor):
        lease = OwnedFileDescriptorLease.acquire(descriptor, label="root diagnostic directory")
        self.stack.callback(lease.close)
        return descriptor

    def child(self, parent, name, *, create=False, fresh=False):
        name = _component(name)
        key = (parent, name)
        if key in self.children:
            sdk.require(not fresh, "root diagnostic destination already exists")
            return self.children[key]
        if create:
            try:
                os.mkdir(name, mode=0o700, dir_fd=parent)
            except FileExistsError:
                if fresh:
                    raise
        descriptor = self._own(os.open(name, self.flags, dir_fd=parent))
        observed = os.fstat(descriptor)
        sdk.require(stat.S_ISDIR(observed.st_mode), "root diagnostic parent is not a directory")
        self.children[key] = descriptor
        self.identities.append((parent, name, descriptor, observed.st_dev, observed.st_ino))
        return descriptor

    def absolute(self, parts, *, create=False):
        descriptor = self.root
        for index, name in enumerate(parts):
            descriptor = self.child(descriptor, name, create=create,
                                    fresh=create and index == len(parts) - 1)
        return descriptor

    def relative(self, descriptor, parts, *, create=False):
        for name in parts:
            descriptor = self.child(descriptor, name, create=create)
        return descriptor

    def verify(self):
        for parent, name, descriptor, device, inode in self.identities:
            name = _component(name)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            opened = os.fstat(descriptor)
            sdk.require(stat.S_ISDIR(named.st_mode)
                        and (named.st_dev, named.st_ino) == (device, inode)
                        and (opened.st_dev, opened.st_ino) == (device, inode),
                        "root diagnostic directory changed during collection")


def _single_link(metadata):
    sdk.require(metadata.st_nlink == 1, "root diagnostic has another hard link")


def _write_at(parent, name, payload):
    name = _component(name)
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         mode=0o600, dir_fd=parent)
    lease = OwnedFileDescriptorLease.acquire(descriptor, label="root diagnostic output")
    try:
        metadata = os.fstat(descriptor)
        sdk.require(stat.S_ISREG(metadata.st_mode), "root diagnostic output is not a regular file")
        _single_link(metadata)
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            sdk.require(written > 0, "root diagnostic copy stopped before completion")
            remaining = remaining[written:]
        chunks = []
        copied = consume_regular_snapshot_at(parent, name, display_path=Path(name),
            maximum=max(1, len(payload)), label="root diagnostic output", consume=chunks.append,
            validate_metadata=_single_link)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        sdk.require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1
                    and (named.st_dev, named.st_ino) == (metadata.st_dev, metadata.st_ino)
                    and b"".join(chunks) == payload,
                    "root failure diagnostic copy differs")
        return copied
    finally:
        lease.close()


def _missing(error):
    # The descriptor snapshot reader retains the opening error as its cause.
    return isinstance(error, FileNotFoundError) or isinstance(error.__cause__, FileNotFoundError)


def retain(directory: Path, destination: Path, *, stages, scope: str) -> dict:
    # Only the Linux/macOS C and Swift runners use this collector. An unsupported
    # host must preserve the original command failure without unsafe path I/O.
    sdk.require(os.name == "posix" and os.open in os.supports_dir_fd
                and all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")),
                "root diagnostics require descriptor-relative POSIX I/O")
    source_parts, output_parts = _root_parts(directory), _root_parts(destination)
    sdk.require(output_parts[-1] == "failure-diagnostics",
                "root diagnostic destination must name failure-diagnostics")
    sdk.require(source_parts[:len(output_parts)] != output_parts
                and output_parts[:len(source_parts)] != source_parts,
                "root diagnostic input and output directories must be disjoint")
    selected = selected_files(stages)
    paths = {name: _diagnostic_parts(name) for name in selected}
    result = {"schema_version": 1, "kind": "qperiapt.root_failure_diagnostics",
              "completed": False, "release_claim_eligible": False,
              "root_cause_confirmed": False, "scope": scope,
              "files": {}, "missing": [], "unavailable": {}}
    total = 0
    with ExitStack() as stack:
        directories = _Directories(stack)
        output = directories.absolute(output_parts, create=True)
        source, source_error = None, None
        try:
            source = directories.absolute(source_parts)
        except (OSError, ValueError) as error:
            source_error = error
        for name, maximum in selected.items():
            parts = paths[name]
            chunks = []
            try:
                if source_error is not None:
                    raise source_error
                parent = directories.relative(source, parts[:-1])
                original = consume_regular_snapshot_at(parent, parts[-1], display_path=Path(name),
                    maximum=maximum, label="root failure diagnostic", consume=chunks.append,
                    validate_metadata=_single_link)
            except (OSError, ValueError) as error:
                if _missing(error):
                    result["missing"].append(name)
                else:
                    result["unavailable"][name] = ("unsafe_runtime_directory"
                        if isinstance(error, OSError) and error.errno in (errno.ELOOP, errno.ENOTDIR)
                        else type(error).__name__)
                continue
            if total + original.size > MAX_TOTAL_BYTES:
                result["unavailable"][name] = "total_byte_bound"
                continue
            parent = directories.relative(output, parts[:-1], create=True)
            copied = _write_at(parent, parts[-1], b"".join(chunks))
            sdk.require(copied.sha256 == original.sha256, "root failure diagnostic copy differs")
            result["files"][name] = {"sha256": original.sha256, "bytes": original.size}
            total += original.size
        result["retained_bytes"] = total
        directories.verify()
        _write_at(output, "FAILURE_DIAGNOSTICS.json",
                  (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
        directories.verify()
    return result


@contextmanager
def preserve(directory: Path, destination: Path, *, stages, scope: str):
    """Export before temporary cleanup and re-raise the original failure once."""
    try:
        yield
    except Exception as primary:
        try:
            retain(directory, destination, stages=stages, scope=scope)
        except Exception as secondary:
            primary.add_note("Root failure diagnostic export failed; secondary error is chained.")
            raise primary from secondary
        primary.add_note(f"Incomplete root observations retained at {destination}")
        raise
