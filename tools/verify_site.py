"""Standalone, standard-library-only verification for the public site snapshot."""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

MANIFEST = "release-manifest.json"
ASSET = re.compile(r"assets/[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8,}\.(?:js|css|wasm)\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
FORBIDDEN_TEXT = re.compile(
    rb"sourceMappingURL\s*=|(?:/Users/|/home/|[A-Za-z]:[\\/]+(?:Users|worktrees)[\\/])|"
    rb"powershell-sandbox-inference|(?:gh[pousr]_[A-Za-z0-9]{20,})|"
    rb"github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


class ArtifactError(ValueError):
    pass


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ArtifactError("Duplicate manifest property.")
        result[key] = value
    return result


def read_manifest(path):
    def reject_constant(value):
        raise ArtifactError("Nonfinite manifest number.")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_pairs, parse_constant=reject_constant)


def is_link(path):
    return path.is_symlink() or (sys.platform == "win32" and bool(path.lstat().st_file_attributes & 0x400))


def file_inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if is_link(path):
            raise ArtifactError("Site artifacts cannot contain links.")
        name = path.relative_to(root).as_posix()
        if path.is_dir():
            if name not in {"assets", "licenses"}:
                raise ArtifactError(f"Unapproved public directory: {name}")
            continue
        if not path.is_file():
            raise ArtifactError(f"Unsupported public filesystem entry: {name}")
        if path.stat().st_nlink != 1:
            raise ArtifactError("Site artifacts cannot contain hard links.")
        if name == MANIFEST:
            continue
        if name not in {"index.html", "licenses/third-party.txt"} and not ASSET.fullmatch(name):
            raise ArtifactError(f"Unapproved public file: {name}")
        data = path.read_bytes()
        if FORBIDDEN_TEXT.search(data):
            raise ArtifactError(f"Sensitive path, credential or source-map marker in {name}")
        if path.suffix == ".wasm":
            check_wasm(data)
        result[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    return result


def _leb(data, start):
    value = 0
    for shift in range(0, 35, 7):
        if start >= len(data):
            raise ArtifactError("Truncated Wasm section length.")
        byte = data[start]
        start += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, start
    raise ArtifactError("Invalid Wasm section length.")


def check_wasm(data):
    if data[:8] != b"\0asm\x01\0\0\0":
        raise ArtifactError("Invalid Wasm module header.")
    cursor = 8
    while cursor < len(data):
        kind = data[cursor]
        length, start = _leb(data, cursor + 1)
        end = start + length
        if end > len(data):
            raise ArtifactError("Truncated Wasm section.")
        if kind == 0:
            name_length, name_start = _leb(data, start)
            if name_start + name_length > end:
                raise ArtifactError("Invalid Wasm custom section name.")
            name = data[name_start:name_start + name_length]
            if name.startswith(b".debug") or name in {b"external_debug_info", b"sourceMappingURL"}:
                raise ArtifactError("Wasm debug/source-map sections cannot be published.")
        cursor = end


JS_TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\r\n]*|/\*.*?\*/)"""
    r"""|(?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
    r"""|(?P<template>`(?:\\.|[^`\\])*`)"""
    r"""|(?P<regex>/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\r\n])+/[dgimsuvy]*)"""
    r"""|(?P<name>[A-Za-z_$][\w$]*)|(?P<punct>.)""",
    re.DOTALL,
)


def javascript_references(text):
    # Asset operands are code tokens, not words inside catalogs or diagnostics.
    tokens = []
    cursor = 0
    prefix_words = {"return", "throw", "case", "delete", "void", "typeof", "instanceof", "in", "of", "yield", "await"}
    while cursor < len(text):
        if text[cursor] == "/" and not text.startswith(("//", "/*"), cursor) and tokens:
            kind, value = tokens[-1]
            expression_end = (
                kind in {"string", "template", "regex"} or
                (kind == "name" and (value not in prefix_words or (len(tokens) > 1 and tokens[-2][1] == "."))) or
                value in {")", "]", "}"} or value.isdigit() or
                (len(tokens) > 1 and value in {"+", "-"} and tokens[-2][1] == value)
            )
            if expression_end:
                tokens.append(("punct", "/"))
                cursor += 1
                continue
        match = JS_TOKEN.match(text, cursor)
        if match is None:
            raise ArtifactError("Unable to read an emitted JavaScript token.")
        if match.lastgroup != "skip":
            tokens.append((match.lastgroup, match.group()))
        cursor = match.end()
    references = []
    for index, (kind, value) in enumerate(tokens):
        if kind != "name" or value not in {"new", "import", "export"} or (index and tokens[index - 1][1] == "."):
            continue
        following = tokens[index + 1:index + 4]
        if value == "new" and len(following) >= 3 and following[0][1] == "URL" and following[1][1] == "(":
            if following[2][0] == "string":
                references.append(following[2][1][1:-1])
        elif value == "import" and following:
            if following[0][0] == "string":
                references.append(following[0][1][1:-1])
            elif following[0][1] == "(" and len(following) > 1 and following[1][0] == "string":
                references.append(following[1][1][1:-1])
        if value not in {"import", "export"} or not following or following[0][1] in {".", "(", ":"}:
            continue
        if value == "export" and following[0][1] not in {"{", "*"}:
            continue
        for offset in range(index + 1, len(tokens)):
            token = tokens[offset]
            if token[1] == ";":
                break
            if token == ("name", "from") and offset + 1 < len(tokens) and tokens[offset + 1][0] == "string":
                references.append(tokens[offset + 1][1][1:-1])
                break
    return references


def _references(name, data):
    if not name.endswith((".html", ".css", ".js")):
        return []
    text = data.decode("utf-8")
    if name.endswith(".html"):
        return re.findall(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', text)
    if name.endswith(".css"):
        return [match.strip("\"' ") for match in re.findall(r"url\(([^)]+)\)", text)]
    if name.endswith(".js"):
        return javascript_references(text)
    return []


def check_closure(root, files):
    required = {"index.html", "licenses/third-party.txt"}
    if not required <= files.keys() or not any(name.endswith(".wasm") for name in files):
        raise ArtifactError("Site must include its entry, notices and real Wasm module.")
    seen = set()
    pending = ["index.html"]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for reference in _references(name, (root / name).read_bytes()):
            url = urlsplit(reference)
            if url.scheme or url.netloc or reference.startswith(("/", "\\")) or "\\" in reference:
                raise ArtifactError(f"Non-relative asset URL in {name}")
            if not url.path:
                continue
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(url.path)))
            if target not in files:
                raise ArtifactError(f"Missing static asset referenced by {name}: {target}")
            pending.append(target)
    orphaned = {name for name in files if ASSET.fullmatch(name)} - seen
    if orphaned:
        raise ArtifactError(f"Unreferenced executable assets: {', '.join(sorted(orphaned))}")
    worker_files = [name for name in seen if "worker-" in name and name.endswith(".js")]
    if not worker_files:
        raise ArtifactError("The site must load a separately emitted analysis worker.")


def release_runtime(build, metadata):
    if not isinstance(metadata, dict) or type(metadata.get("version")) is not int or metadata.get("version") != 1 or metadata.get("paths") != ["airbus"]:
        raise ArtifactError("Missing complete browser runtime metadata.")
    if metadata.get("inputHashVersion") != "browser-input-v1":
        raise ArtifactError("Unsupported runtime input hash contract.")
    runtime = metadata.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("sourceDirty") is not False:
        raise ArtifactError("Public promotion requires a clean runtime source snapshot.")
    revision = runtime.get("sourceRevision")
    if not isinstance(revision, str) or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", revision):
        raise ArtifactError("Runtime source revision is unavailable.")
    if runtime.get("buildId") != build["id"] or any(
        runtime.get(field) != build[field] for field in ("sourceFingerprint", "schemaFingerprints")
    ):
        raise ArtifactError("Release/runtime build identity mismatch.")
    if runtime.get("coreIdentity") != "sha256:" + build["sourceFingerprint"]:
        raise ArtifactError("Missing runtime core identity.")
    if not {"request", "result", "lowering-result", "semantic-ir", "mxc"} <= build["schemaFingerprints"].keys():
        raise ArtifactError("Missing required runtime schema identities.")
    compiler = runtime.get("compiler")
    if not isinstance(compiler, dict) or any(not isinstance(compiler.get(name), str) or not compiler[name].strip() for name in ("rustc", "c")):
        raise ArtifactError("Missing actual runtime compiler identities.")
    for field in ("parserVersion", "parserPatch", "wasmBindgenVersion", "canonicalIRVersion", "sourceWorkspace"):
        if not isinstance(runtime.get(field), str) or not runtime[field]:
            raise ArtifactError(f"Missing runtime {field}.")
    for field in ("flagsFingerprint", "cFlagsFingerprint"):
        if not isinstance(runtime.get(field), str) or not HASH.fullmatch(runtime[field]):
            raise ArtifactError(f"Missing runtime {field}.")
    if runtime.get("target") != "wasm32-unknown-unknown" or runtime.get("canonicalIRVersion") != "browser-ir-v1":
        raise ArtifactError("Unsupported runtime target/IR contract.")
    for field in ("browserApiVersion", "contractVersion"):
        if type(runtime.get(field)) is not int or runtime[field] != 1:
            raise ArtifactError("Unsupported browser runtime API contract.")
    if FORBIDDEN_TEXT.search(json.dumps(metadata, ensure_ascii=True, allow_nan=False).encode("utf-8")):
        raise ArtifactError("Runtime release metadata contains an unreviewed sensitive marker.")
    return metadata


def create_manifest(root, build, runtime_metadata):
    if not isinstance(build, dict) or set(build) != {"id", "sourceFingerprint", "schemaFingerprints"}:
        raise ArtifactError("Unexpected public build identity fields.")
    for field in ("id", "sourceFingerprint"):
        if not isinstance(build[field], str) or not HASH.fullmatch(build[field]):
            raise ArtifactError(f"Invalid build {field}.")
    schemas = build["schemaFingerprints"]
    if not isinstance(schemas, dict) or not schemas:
        raise ArtifactError("Missing runtime schema fingerprints.")
    for name, digest in schemas.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ArtifactError("Invalid public schema name.")
        if not isinstance(digest, str) or not HASH.fullmatch(digest):
            raise ArtifactError("Invalid public schema digest.")
    files = file_inventory(root)
    check_closure(root, files)
    return {"version": 1, "build": build, "runtimeMetadata": release_runtime(build, runtime_metadata), "files": files}


def verify(root):
    root = Path(root)
    if is_link(root):
        raise ArtifactError("Site root cannot be a link.")
    manifest = read_manifest(root / MANIFEST)
    if not isinstance(manifest, dict) or set(manifest) != {"version", "build", "runtimeMetadata", "files"} or type(manifest["version"]) is not int or manifest["version"] != 1:
        raise ArtifactError("Invalid release manifest fields/version.")
    actual = create_manifest(root, manifest["build"], manifest["runtimeMetadata"])
    if json.dumps(manifest, sort_keys=True) != json.dumps(actual, sort_keys=True):
        raise ArtifactError("Release manifest does not match the complete site snapshot.")
    return hashlib.sha256((root / MANIFEST).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    options = parser.parse_args()
    try:
        digest = verify(options.site)
    except (ArtifactError, OSError, UnicodeError, json.JSONDecodeError) as error:
        parser.exit(1, f"Static artifact verification failed: {error}\n")
    print(f"Verified public site; manifest SHA-256: {digest}")


if __name__ == "__main__":
    main()
