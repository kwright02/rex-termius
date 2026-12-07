#!/usr/bin/env python3
"""Termius vault reader for the rex-termius extension.

Reads the Termius desktop vault (Chromium IndexedDB LevelDB, field-level
libsodium secretbox encryption), decrypts it with the localKey from Windows
Credential Manager, and prints JSON for the Rex Lua extension.

Commands
  hosts             [{id,label,address,port,username,group,tags,keyId,keyLabel}]
  keys              [{id,label,hasPrivateKey,hasPassphrase,linked}]  (no secret material)
  key <id-or-label> private key PEM to stdout; passphrase (if any) to stderr
  keyfile <id> <path>  write key PEM to <path>, lock ACLs read-only, print path
                    (windowless-safe: no console children; use under pythonw)
  stats             vault statistics
  purge-cache [dir]  delete decrypted *.json cache files in <dir>
                    (default <project>/.cache) so no vault data outlives a pane

Overrides
  --data-dir DIR    Termius app data dir (default %%APPDATA%%\\Termius, or TERMIUS_DATA)
  --local-key-file  read the base64 localKey from a file instead of Credential Manager
  --copy            copy the LevelDB dir to a temp dir before reading (if Termius locks it)

Exit codes: 0 ok, 2 key not found, 3 vault/key not found, 4 decryption failed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "vendor"))

from termius_export.crypto import Decryptor  # noqa: E402
from termius_export.envelope import first_ciphertext  # noqa: E402
from termius_export.localkey import LocalKeyNotFound, find_local_key  # noqa: E402
from termius_export.normalize import build_model  # noqa: E402
from termius_export.source import locate_leveldb, read_tables  # noqa: E402


def sample_ciphertext(tables) -> str | None:
    """One encrypted field from the vault, used to test a candidate localKey."""
    for rows in tables.tables.values():
        for row in rows:
            for value in row.values():
                ct = first_ciphertext(value)
                if ct:
                    return ct
    return None


def obtain_decryptor(tables: dict, local_key_file: str | None) -> Decryptor:
    if local_key_file:
        return Decryptor.from_base64(Path(local_key_file).read_text(encoding="utf-8"))

    sample = sample_ciphertext(tables)
    if sample is None:
        print("no encrypted fields found in vault", file=sys.stderr)
        sys.exit(4)

    # find_local_key hands candidates over as base64 strings, as read from the keyring.
    def validate(candidate: str) -> bool:
        try:
            Decryptor.from_base64(candidate).field(sample)
            return True
        except Exception:
            return False

    try:
        key_b64, _source = find_local_key(validate)
    except LocalKeyNotFound as exc:
        print(f"{exc}\nfallback: bin/get-localkey.ps1 > file, then --local-key-file",
              file=sys.stderr)
        sys.exit(3)
    return Decryptor.from_base64(key_b64)


def load(data_dir: str | None, local_key_file: str | None, copy: bool):
    if not data_dir:
        appdata = os.environ.get("APPDATA")
        if not appdata:
            print("APPDATA not set; pass --data-dir", file=sys.stderr)
            sys.exit(3)
        data_dir = str(Path(appdata) / "Termius")
    leveldb_dir = locate_leveldb(data_dir)
    if copy:
        tmp = Path(tempfile.mkdtemp(prefix="termius-vault-"))
        target = tmp / leveldb_dir.name
        shutil.copytree(leveldb_dir, target, dirs_exist_ok=True)
        leveldb_dir = target
    tables = read_tables(leveldb_dir)
    dec = obtain_decryptor(tables, local_key_file)
    return build_model(tables, dec)


def cmd_hosts(model) -> int:
    out = []
    for h in model.hosts:
        out.append({
            "id": h.id,
            "label": h.label,
            "address": h.address,
            "port": h.port,
            "username": h.username,
            "group": h.group,
            "tags": h.tags,
            "keyId": h.key.id if h.key else None,
            "keyLabel": h.key.label if h.key else None,
            "hasPassword": bool(h.password),
        })
    json.dump(out, sys.stdout, ensure_ascii=False)
    return 0


def cmd_keys(model) -> int:
    out = [{
        "id": k.id,
        "label": k.label,
        "hasPrivateKey": bool(k.private_key),
        "hasPassphrase": k.has_passphrase,
        "linked": k.linked,
    } for k in model.keys]
    json.dump(out, sys.stdout, ensure_ascii=False)
    return 0


def cmd_key(model, needle: str) -> int:
    k = _find_key(model, needle)
    if k is None:
        print(f"no key matches {needle!r}", file=sys.stderr)
        return 2
    if not k.private_key:
        print(f"key {k.label!r} has no private key material", file=sys.stderr)
        return 2
    sys.stdout.write(k.private_key.rstrip("\n") + "\n")
    if k.passphrase:
        print(f"passphrase: {k.passphrase}", file=sys.stderr)
    return 0


def _find_key(model, needle: str):
    matches = [k for k in model.keys
               if k.id == needle or k.label.lower() == needle.lower()]
    if len(matches) > 1:
        matches = [k for k in matches if k.private_key] or matches
    return matches[0] if matches else None


def cmd_keyfile(model, needle: str, path: str) -> int:
    k = _find_key(model, needle)
    if k is None:
        print(f"no key matches {needle!r}", file=sys.stderr)
        return 2
    if not k.private_key:
        print(f"key {k.label!r} has no private key material", file=sys.stderr)
        return 2
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(k.private_key.rstrip("\n") + "\n", encoding="ascii")
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    if user and os.name == "nt":
        # CREATE_NO_WINDOW keeps this windowless even under pythonw.
        subprocess.run(
            ["icacls", str(target), "/inheritance:r", "/grant:r", f"{user}:R"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=0x08000000, timeout=30)
    print(str(target))
    return 0


def purge_cache(cache_dir: str | None = None) -> int:
    """Delete decrypted vault cache files. Never touches anything else.

    The Lua side caches decrypted vault reads in <project>/.cache/*.json;
    panes call this on exit so decrypted data never outlives the pane that
    needed it. Only plain *.json files directly in that directory are
    removed — unknown files, other extensions, and subdirectories stay.
    """
    root = Path(cache_dir) if cache_dir else HERE.parent / ".cache"
    try:
        if root.is_dir():
            for f in root.glob("*.json"):
                if f.is_file():
                    try:
                        f.unlink()
                    except OSError:
                        pass
    except OSError:
        pass
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="termius_vault")
    p.add_argument("command",
                   choices=["hosts", "keys", "key", "keyfile", "stats",
                            "purge-cache"])
    p.add_argument("needle", nargs="?", help="key id or label for 'key'/'keyfile'")
    p.add_argument("path", nargs="?", help="destination path for 'keyfile'")
    p.add_argument("--data-dir", default=os.environ.get("TERMIUS_DATA"))
    p.add_argument("--local-key-file", default=None)
    p.add_argument("--copy", action="store_true")
    args = p.parse_args()

    if args.command == "purge-cache":
        return purge_cache(args.needle)  # needle doubles as the cache dir

    try:
        model = load(args.data_dir, args.local_key_file, args.copy)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 3

    if args.command == "hosts":
        return cmd_hosts(model)
    if args.command == "keys":
        return cmd_keys(model)
    if args.command == "key":
        if not args.needle:
            print("key command needs an id or label", file=sys.stderr)
            return 2
        return cmd_key(model, args.needle)
    if args.command == "keyfile":
        if not args.needle or not args.path:
            print("keyfile command needs an id and a path", file=sys.stderr)
            return 2
        return cmd_keyfile(model, args.needle, args.path)
    return cmd_stats(model)


def cmd_stats(model) -> int:
    json.dump({"stats": model.stats(), "source": model.source},
              sys.stdout, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
