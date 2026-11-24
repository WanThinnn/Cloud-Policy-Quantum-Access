"""Run the real credential-store round trip with synthetic keys, isolated on Unix."""
import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
TEST = "store::tests::credential_store_round_trip_and_aad_binding"


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def test_binary():
    result = run("cargo", "test", "--locked", "--manifest-path", ROOT / "Cargo.toml", "--lib", "--no-run",
                 "--message-format=json", stdout=subprocess.PIPE, text=True)
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item.get("executable") and item["profile"]["test"]:
            return Path(item["executable"])
    raise RuntimeError("Cargo did not produce the agent test binary.")


def execute(binary):
    run(binary, TEST, "--exact", "--ignored", "--nocapture", timeout=30)


def linux_child(binary):
    control = Path(os.environ["XDG_RUNTIME_DIR"]) / "keyring"
    control.mkdir(mode=0o700)
    daemon = subprocess.Popen([
        "gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets",
        "--control-directory", str(control),
    ], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # This password protects only this disposable fixture, never a user's keyring.
        daemon.stdin.write(b"cpqa-disposable-keyring-fixture\n")
        daemon.stdin.close()
        for _ in range(50):
            if daemon.poll() is not None:
                raise RuntimeError("The fixture keyring stopped before becoming ready.")
            ready = subprocess.run([
                "dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus",
                "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", "string:org.freedesktop.secrets",
            ], capture_output=True, text=True, timeout=5)
            if "boolean true" in ready.stdout:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("The fixture Secret Service did not start.")
        execute(binary)
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()


def macos_keychain(binary, directory):
    # Use a separate unlocked keychain, then restore the original search/default state.
    keychain = directory / "cpqa-test.keychain-db"
    original = run("security", "default-keychain", "-d", "user", capture_output=True, text=True).stdout.strip().strip('"')
    search = shlex.split(run("security", "list-keychains", "-d", "user", capture_output=True, text=True).stdout)
    run("security", "create-keychain", "-p", "cpqa-disposable-fixture", keychain)
    try:
        run("security", "list-keychains", "-d", "user", "-s", keychain, *search)
        run("security", "default-keychain", "-d", "user", "-s", keychain)
        run("security", "unlock-keychain", "-p", "cpqa-disposable-fixture", keychain)
        execute(binary)
    finally:
        run("security", "default-keychain", "-d", "user", "-s", original)
        run("security", "list-keychains", "-d", "user", "-s", *search)
        run("security", "delete-keychain", keychain)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux-child", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.linux_child:
        linux_child(args.linux_child)
        return
    binary = test_binary()
    with tempfile.TemporaryDirectory(prefix="cpqa-os-keyring-") as directory:
        root = Path(directory)
        if platform.system() == "Linux":
            environment = {**os.environ, "HOME": str(root)}
            for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
                path = root / name.lower()
                path.mkdir(mode=0o700)
                environment[name] = str(path)
            # Never connect this fixture to the user's existing Secret Service.
            environment.pop("GNOME_KEYRING_CONTROL", None)
            run("dbus-run-session", "--", sys.executable, Path(__file__).resolve(), "--linux-child", binary,
                env=environment, timeout=60)
        elif platform.system() == "Darwin":
            macos_keychain(binary, root)
        elif platform.system() == "Windows":
            execute(binary)
        else:
            raise RuntimeError("Unsupported platform.")


if __name__ == "__main__":
    main()
