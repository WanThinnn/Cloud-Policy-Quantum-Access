#!/usr/bin/env python3
"""Install the matched Linux Vault plugin/native pair from upstream release metadata."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import urllib.request
import zipfile


def select_asset(metadata, arch, expected_sha256=""):
    if arch != "amd64":
        raise ValueError("The upstream Vault release supports linux/amd64 only")
    tag = metadata.get("tag_name", "")
    if not isinstance(tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", tag):
        raise ValueError("Invalid upstream release tag")
    if metadata.get("draft") or metadata.get("prerelease"):
        raise ValueError("Select a published stable upstream release")
    name = f"vault-plugin-abe_linux_x86_64_{tag}.zip"
    assets = [asset for asset in metadata.get("assets", []) if asset.get("name") == name]
    if len(assets) != 1:
        raise ValueError(f"Release {tag} must contain exactly one {name}; no automatic source fallback")
    asset = assets[0]
    digest = asset.get("digest", "")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Vault release asset must have a GitHub SHA-256 digest")
    sha256 = digest.removeprefix("sha256:")
    if expected_sha256 and expected_sha256 != sha256:
        raise ValueError("Release digest differs from the selected build digest")
    url = asset.get("browser_download_url", "")
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/releases/download/" + re.escape(tag + "/" + name), url):
        raise ValueError("Invalid upstream release download URL")
    return tag, asset, sha256


def extract_package(archive, destination, tag):
    """Reject malformed ZIPs before extraction; preserve upstream notices verbatim."""
    root_name = f"vault-plugin-abe_linux_x86_64_{tag}"
    with zipfile.ZipFile(archive) as zipped:
        members = zipped.infolist()
        if sum(member.file_size for member in members) > 1024 ** 3:
            raise ValueError("Vault package exceeds the extraction budget")
        names = set()
        for member in members:
            path = PurePosixPath(member.filename)
            if (not path.parts or path.parts[0] != root_name or path.is_absolute()
                    or ".." in path.parts or "\\" in member.filename or ":" in member.filename
                    or stat.S_ISLNK(member.external_attr >> 16) or member.filename in names):
                raise ValueError("Unsafe or duplicate Vault package entry")
            names.add(member.filename)
        zipped.extractall(destination)
    package = destination / root_name
    if (package / "VERSION").read_text(encoding="utf-8").strip() != tag.removeprefix("v"):
        raise ValueError("Vault package VERSION differs from its release tag")
    for name in ("vault-plugin-abe", "libhybrid-pq-cp-abe.so"):
        with (package / name).open("rb") as stream:
            header = stream.read(20)
        if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise ValueError(f"{name} is not a Linux x86_64 ELF binary")
    return package


def install_release(metadata, output, arch, expected_sha256=""):
    tag, asset, digest = select_asset(metadata, arch, expected_sha256)
    with tempfile.TemporaryDirectory(prefix="cpqa-crypto-release-") as temporary:
        staging = Path(temporary)
        archive = staging / "vault.zip"
        request = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "CPQA-Docker"})
        with urllib.request.urlopen(request, timeout=120) as response, archive.open("wb") as target:
            shutil.copyfileobj(response, target)
        with archive.open("rb") as stream:
            actual_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual_digest != digest:
            raise ValueError("Vault release archive SHA-256 mismatch")
        package = extract_package(archive, staging / "extracted", tag)
        output.mkdir(parents=True, exist_ok=True)
        for directory, name in (("lib", "libhybrid-pq-cp-abe.so"), ("plugin", "vault-plugin-abe")):
            target = output / directory / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(package / name), target)
            target.chmod(0o755)
        # Keep licensing/source notices and docs from the exact distributed package.
        shutil.copytree(package, output / "notices", dirs_exist_ok=True)
        repository = asset["browser_download_url"].split("/releases/")[0]
        (output / "source.env").write_text(
            f"CRYPTO_SOURCE=release\nCRYPTO_REPOSITORY={repository}\nCRYPTO_RELEASE_TAG={tag}\n"
            f"CRYPTO_VERSION={tag.removeprefix('v')}\nCRYPTO_ARCHIVE={asset['name']}\n"
            f"CRYPTO_SHA256={digest}\nCRYPTO_CPQA_PATCHES=none\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--arch", default="amd64")
    parser.add_argument("--expected-sha256", default="")
    args = parser.parse_args()
    install_release(json.loads(args.metadata.read_text(encoding="utf-8")), args.output, args.arch, args.expected_sha256)


if __name__ == "__main__":
    main()
