#!/usr/bin/env python3
"""MANIFEST.json, SHA256SUMS and bundle.env of an on-prem bundle (scripts/onprem/build-bundle.sh, step 8).

Runs on the build machine only; standard library only. The image digests come from the saved archive itself, never
from the builder's daemon: the archive is the gzip'd output of `docker save` (an OCI layout: index.json names every
image with the io.containerd.image.name / org.opencontainers.image.ref.name annotations and gives its manifest digest;
manifest.json gives each image's Config blob, whose name is the config digest the classic image store reports as the
image id). Every manifest and config blob is hashed while the archive streams by, so a digest that does not match its
blob is refused.

Writes, in this order:
  bundle.env      KEY=VALUE: DSS_BUNDLE_VERSION, DSS_API_URL, DSS_ALEMBIC_HEAD, DSS_IMAGE_<KEY>=<tag>@<digest>,
                  DSS_CONFIG_<KEY>=<config digest> (install.sh reads it without sourcing and checks every value)
  MANIFEST.json   schema devsecshield.onprem-bundle/1 (plan section f); files[] = every file but MANIFEST.json and
                  SHA256SUMS
  SHA256SUMS      every file but itself, MANIFEST.json included, sorted
then checks that MANIFEST files[] and SHA256SUMS name the same files with the same hashes.

  python3 -I scripts/onprem/lib/manifest.py --bundle DIR --archive images/devsecshield-images-V.tar.gz --version V \\
      --api-url https://api.example --alembic-head REV --build-sha SHA --build-ref REF [--dirty] \\
      --docker-version 29.0.0 --backend-version V --scan-node-version 1.0.1 \\
      --image BACKEND=localhost/devsecshield-onprem/devsecshield-backend:V ... \\
      --upstream POSTGRES=postgres:15-alpine@sha256:...
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

SCHEMA = "devsecshield.onprem-bundle/1"
IMAGE_KEYS = ("POSTGRES", "MONGO", "RABBITMQ", "MINIO", "MAILPIT", "NGINX", "BACKEND", "FRONTEND", "SCAN_WORKER",
              "DAST_WORKER")  # lib/common.sh IMAGE_KEYS
# lib/common.sh: the shapes install.sh accepts
TAG_RE = re.compile(r"[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]{1,128}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}")
API_URL_RE = re.compile(r"https://[a-z0-9.-]+(:[0-9]{1,5})?")
REVISION_RE = re.compile(r"[0-9A-Za-z_]{1,64}")
SHA_RE = re.compile(r"[0-9a-f]{40}")
SMALL = 4 << 20  # manifests and configs are small: blobs up to this size are hashed as they stream by
CHUNK = 1 << 20


class BundleError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _names(ref: str) -> set[str]:
    """The spellings an image reference may have in index.json (docker.io/library/ for an official image)."""
    names = {ref}
    first = ref.split("/", 1)[0]
    if "/" not in ref:
        names.add(f"docker.io/library/{ref}")
    elif "." not in first and ":" not in first and first != "localhost":
        names.add(f"docker.io/{ref}")
    return names


def read_archive(path: Path) -> tuple[list[dict], list[dict], dict[str, int], dict[str, str]]:
    """(index.json manifests, manifest.json entries, blob sizes, sha256 of the small blobs) of a gzip'd docker save."""
    index = manifest = None
    sizes: dict[str, int] = {}
    small: dict[str, str] = {}
    with tarfile.open(path, mode="r|gz") as tf:
        for member in tf:
            if not member.isfile():
                continue
            name = member.name.removeprefix("./")
            fh = tf.extractfile(member)
            if fh is None:
                continue
            if name in ("index.json", "manifest.json"):
                data = json.loads(fh.read())
                if name == "index.json":
                    index = data
                else:
                    manifest = data
                continue
            if name.startswith("blobs/sha256/"):
                sizes[name] = member.size
                if member.size <= SMALL:
                    small[name] = hashlib.sha256(fh.read()).hexdigest()
    if index is None or manifest is None:
        raise BundleError(f"{path.name} is not a docker save archive (no index.json / manifest.json)")
    return index.get("manifests") or [], manifest, sizes, small


def image_digests(path: Path, refs: dict[str, str]) -> dict[str, dict]:
    """KEY -> {digest, config_digest, size} for every KEY=ref, read from the archive."""
    manifests, entries, sizes, small = read_archive(path)
    out: dict[str, dict] = {}
    for key, ref in refs.items():
        names = _names(ref)
        found = [m for m in manifests if (m.get("annotations") or {}).get("io.containerd.image.name") in names
                 or (m.get("annotations") or {}).get("org.opencontainers.image.ref.name") in names]
        digests = {m.get("digest") for m in found}
        if len(digests) != 1:
            raise BundleError(f"{ref}: {len(digests)} manifests in index.json of {path.name} (exactly one is needed)")
        digest = digests.pop()
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise BundleError(f"{ref}: malformed manifest digest in index.json")
        blob = "blobs/sha256/" + digest.split(":", 1)[1]
        if small.get(blob) != digest.split(":", 1)[1]:
            raise BundleError(f"{ref}: its manifest blob is missing from the archive or does not match {digest}")
        tagged = [e for e in entries if names & set(e.get("RepoTags") or [])]
        if len(tagged) != 1:
            raise BundleError(f"{ref}: {len(tagged)} entries in manifest.json of {path.name} (exactly one is needed)")
        entry = tagged[0]
        config = str(entry.get("Config", ""))
        m = re.fullmatch(r"(?:blobs/sha256/)?([0-9a-f]{64})(?:\.json)?", config)
        if not m:
            raise BundleError(f"{ref}: malformed Config {config!r} in manifest.json")
        config_digest = f"sha256:{m.group(1)}"
        if config.startswith("blobs/") and small.get(config) != m.group(1):
            raise BundleError(f"{ref}: its config blob is missing from the archive or does not match {config_digest}")
        size = sum(sizes.get(b, 0) for b in [config, *(entry.get("Layers") or [])])
        out[key] = {"digest": digest, "config_digest": config_digest, "size": size}
    return out


def walk(bundle: Path) -> list[str]:
    """Every regular file of the bundle but MANIFEST.json and SHA256SUMS, bundle-relative, sorted (C order).
    A symlink or any other non-regular file is refused: install.sh would refuse the bundle."""
    files = []
    for p in sorted(bundle.rglob("*")):
        rel = p.relative_to(bundle).as_posix()
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise BundleError(f"{rel}: not a regular file or directory")
        if p.is_file() and rel not in ("MANIFEST.json", "SHA256SUMS"):
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+/-]*", rel):
                raise BundleError(f"{rel}: a file name install.sh does not accept")
            files.append(rel)
    return sorted(files)


def json_field(path: Path, *keys: str) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise BundleError(f"cannot read {path.name}: {exc}") from exc
    return {k: data.get(k) for k in keys}


def write_bundle_env(bundle: Path, args, images: dict[str, dict]) -> None:
    lines = [f"DSS_BUNDLE_VERSION={args.version}", f"DSS_API_URL={args.api_url}",
             f"DSS_ALEMBIC_HEAD={args.alembic_head}"]
    lines += [f"DSS_IMAGE_{k}={args.image[k]}@{images[k]['digest']}" for k in IMAGE_KEYS]
    lines += [f"DSS_CONFIG_{k}={images[k]['config_digest']}" for k in IMAGE_KEYS]
    (bundle / "bundle.env").write_text("\n".join(lines) + "\n")


def build(args) -> dict:
    bundle: Path = args.bundle
    archive = bundle / args.archive
    for value, rx, what in ((args.version, VERSION_RE, "--version"), (args.api_url, API_URL_RE, "--api-url"),
                            (args.alembic_head, REVISION_RE, "--alembic-head")):
        if not rx.fullmatch(value):
            raise BundleError(f"{what} {value!r} is malformed")
    if args.build_sha and not SHA_RE.fullmatch(args.build_sha):
        raise BundleError("--build-sha must be a full 40-character commit")
    missing = [k for k in IMAGE_KEYS if k not in args.image]
    if missing or set(args.image) - set(IMAGE_KEYS):
        raise BundleError(f"--image is needed exactly for {', '.join(IMAGE_KEYS)} (missing: {', '.join(missing)})")
    for key, ref in args.image.items():
        if not TAG_RE.fullmatch(ref):
            raise BundleError(f"--image {key}={ref}: not <name>:<tag>")
    images = image_digests(archive, args.image)
    write_bundle_env(bundle, args, images)
    kb = json_field(bundle / "offline-data" / "crypto_kb.json", "kb_version")
    osv = json_field(bundle / "offline-data" / "osv_snapshot.json", "snapshot_version", "generated_at")
    files = [{"path": rel, "sha256": sha256_file(bundle / rel), "size": (bundle / rel).stat().st_size}
             for rel in walk(bundle)]
    created = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    manifest = {
        "schema": SCHEMA,
        "bundle_version": args.version,
        "created_at": created,
        "build": {"sha": args.build_sha or None, "ref": args.build_ref, "dirty": args.dirty,
                  "docker_version": args.docker_version, "platform": "linux/amd64"},
        "api_url": args.api_url,
        "components": {"backend_version": args.backend_version or args.version,
                       "scan_node_version": args.scan_node_version, "crypto_kb_version": kb["kb_version"],
                       "osv_snapshot_version": osv["snapshot_version"], "osv_generated_at": osv["generated_at"],
                       "alembic_head": args.alembic_head},
        "images": [{"name": key.lower().replace("_", "-"), "ref": args.image[key], **images[key],
                    "upstream": args.upstream.get(key)} for key in IMAGE_KEYS],
        "files": files,
    }
    (bundle / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = sorted([(f["path"], f["sha256"]) for f in files] + [("MANIFEST.json", sha256_file(bundle / "MANIFEST.json"))])
    (bundle / "SHA256SUMS").write_text("".join(f"{sha}  {path}\n" for path, sha in sums))
    self_check(bundle)
    return manifest


def self_check(bundle: Path) -> None:
    """MANIFEST files[] == SHA256SUMS without its MANIFEST.json line, and the hashes are the files' own."""
    manifest = json.loads((bundle / "MANIFEST.json").read_text())
    listed = {}
    for line in (bundle / "SHA256SUMS").read_text().splitlines():
        sha, sep, path = line.partition("  ")
        if not sep or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise BundleError(f"SHA256SUMS: malformed line {line[:80]!r}")
        listed[path] = sha
    in_manifest = {f["path"]: f["sha256"] for f in manifest["files"]}
    if listed.pop("MANIFEST.json", None) != sha256_file(bundle / "MANIFEST.json"):
        raise BundleError("SHA256SUMS does not list MANIFEST.json with its hash")
    if listed != in_manifest:
        raise BundleError("MANIFEST.json files[] and SHA256SUMS differ")
    if set(walk(bundle)) != set(in_manifest):
        raise BundleError("the bundle holds files MANIFEST.json does not list")


def _pairs(values: list[str], what: str) -> dict[str, str]:
    out = {}
    for item in values:
        key, sep, value = item.partition("=")
        if not sep or not key or not value:
            raise BundleError(f"{what} {item!r}: expected KEY=VALUE")
        out[key] = value
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bundle", type=Path, required=True, help="the bundle directory")
    ap.add_argument("--archive", required=True, help="the images archive, relative to the bundle")
    ap.add_argument("--version", required=True)
    ap.add_argument("--api-url", required=True)
    ap.add_argument("--alembic-head", required=True)
    ap.add_argument("--build-sha", default="")
    ap.add_argument("--build-ref", default="")
    ap.add_argument("--dirty", action="store_true")
    ap.add_argument("--docker-version", default="")
    ap.add_argument("--backend-version", default="")
    ap.add_argument("--scan-node-version", default="")
    ap.add_argument("--image", action="append", default=[], help="KEY=<name>:<tag> (one per image)")
    ap.add_argument("--upstream", action="append", default=[], help="KEY=<upstream ref>@sha256:... (infrastructure)")
    args = ap.parse_args(argv)
    try:
        args.image = _pairs(args.image, "--image")
        args.upstream = _pairs(args.upstream, "--upstream")
        manifest = build(args)
    except BundleError as exc:
        print(f"manifest: {exc}", file=sys.stderr)
        return 1
    for img in manifest["images"]:
        print(f"{img['ref']}\t{img['digest']}\t{img['size']}")
    print(f"MANIFEST.json\t{sha256_file(args.bundle / 'MANIFEST.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
