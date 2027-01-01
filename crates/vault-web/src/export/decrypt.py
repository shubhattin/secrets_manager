#!/usr/bin/env python3
"""Open an export of Secrets without any website.

Needs PyNaCl (libsodium):  python3 -m pip install pynacl
                      or:  uv run --with pynacl decrypt.py ...

  python3 decrypt.py boxes/NAME.txt                  one box file
  python3 decrypt.py raw/vault.json                  every box in the raw copy
  python3 decrypt.py raw/vault.json --key-file KEY   a box, with its key file
                                                     instead of the passkey
  --out FOLDER                                       write .txt files instead
                                                     of printing

Passkeys are asked for, never taken from the command line, and used exactly as
typed. Leave one empty to skip a box.
"""

import argparse
import base64
import getpass
import json
import os
import re
import struct
import sys

try:
    from nacl import bindings, pwhash
    from nacl.exceptions import CryptoError
except ImportError:
    sys.exit("This needs PyNaCl: python3 -m pip install pynacl")

BOX_PREFIX = "xchacha20poly1305:"
KEY_BEGIN = "-----BEGIN SECRETS BOX KEY-----"
KEY_END = "-----END SECRETS BOX KEY-----"
# Names Windows keeps for devices, whatever follows the first dot.
RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$", re.I)


class WrongKey(Exception):
    pass


def argon2id(passkey, salt, m_kib, t, p):
    """Argon2id v1.3, 32 bytes. libsodium always uses one lane."""
    if p != 1:
        raise SystemExit("Only one Argon2id lane is supported.")
    return pwhash.argon2id.kdf(
        32, passkey.encode("utf-8"), salt, opslimit=t, memlimit=m_kib * 1024
    )


def aead_open(key, nonce, sealed, aad):
    try:
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            sealed, aad, nonce, key
        )
    except CryptoError:
        raise WrongKey() from None


def unpad(plain):
    """Length (u32, big endian), the bytes, zeros up to a multiple of 256."""
    (length,) = struct.unpack(">I", plain[:4])
    return plain[4 : 4 + length]


def frame(*fields):
    """Each field preceded by its length, as in the app's additional data."""
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


# boxes/*.txt: the format of hash.shubhattin.in/encrypt -----------------------


def open_box_file(text, passkey):
    body = base64.b64decode(text.strip()[len(BOX_PREFIX) :])
    header, nonce, sealed = body[:22], body[22:46], body[46:]
    m_kib, t, p = struct.unpack(">IBB", header[:6])
    key = argon2id(passkey, header[6:22], m_kib, t, p)
    plain = aead_open(key, nonce, sealed, b"v2:" + BOX_PREFIX.encode() + header)
    return unpad(plain).decode("utf-8")


# raw/vault.json: the app's own format (crates/vault-core/src/crypto/v2.rs) -----


class DamagedKey(Exception):
    pass


def box_key_from_passkey(envelope, passkey):
    """The box key, or WrongKey; DamagedKey only if the envelope itself is broken."""
    try:
        salt = base64.b64decode(envelope["salt"])
        m, t, p = int(envelope["m"]), int(envelope["t"]), int(envelope["p"])
        wrapped = base64.b64decode(envelope["wrapped_dek"])
        nonce = base64.b64decode(envelope["nonce"])
        aad = frame(
            b"vault:v2:dek",
            envelope["box_uid"].encode(),
            envelope["alg"].encode(),
            struct.pack(">I", m),
            struct.pack(">I", t),
            struct.pack(">I", p),
            salt,
        )
    except (KeyError, TypeError, ValueError, AttributeError, struct.error):
        raise DamagedKey() from None
    # Errors from here on are what they say (memory, say), not a damaged key.
    kek = argon2id(passkey, salt, m, t, p)
    return aead_open(kek, nonce, wrapped, aad)


def open_item(item, dek, box_uid):
    raw = base64.b64decode(item["payload"])
    aad = frame(b"vault:v2:item", box_uid.encode(), item["item_uid"].encode())
    plain = json.loads(unpad(aead_open(dek, raw[:24], raw[24:], aad)))
    return plain["d"], plain["t"]


def read_key_file(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    match = re.search(re.escape(KEY_BEGIN) + r"(.*?)" + re.escape(KEY_END), text, re.S)
    if not match:
        raise SystemExit(f"{path} isn't a key file.")
    stored = json.loads(match.group(1))
    if stored.get("kind") != "secrets-box-key" or stored.get("v") != 1:
        raise SystemExit(f"{path} is a key file this script doesn't know.")
    key = base64.b64decode(stored["key"])
    if len(key) != 32:
        raise SystemExit(f"{path} is damaged.")
    return stored["box_uid"], key


def box_text(box, entries, damaged):
    rule = "─" * 60
    out = [box["name"], f"{len(entries)} item(s)"]
    if damaged:
        out.append(f"Note: {damaged} item(s) couldn't be read (damaged).")
    for name, text in entries:
        out += ["", rule, "", name.strip() or "(no name)", "", text.rstrip("\r\n") or "(no contents)"]
    return "\n".join(out) + "\n"


def opened_by(box, box_uid, dek):
    """How many items of the box dek opens, bound to box_uid."""
    count = 0
    for item in box["items"]:
        try:
            open_item(item, dek, box_uid)
            count += 1
        except (WrongKey, ValueError, KeyError):
            pass
    return count


def open_raw(path, key_files):
    with open(path, encoding="utf-8") as f:
        export = json.load(f)
    keys = [read_key_file(k) for k in key_files]
    worked = []
    results = []
    for box in export["boxes"]:
        if not box.get("items"):
            continue
        try:
            result = open_raw_box(box, keys, worked)
        except Exception as error:  # One broken box mustn't cost the others.
            print(f"Skipped {box['name']}: {type(error).__name__}.", file=sys.stderr)
            continue
        if result is not None:
            results.append(result)
    return results


def open_raw_box(box, keys, worked):
    try:
        envelope = json.loads(box["key_envelope"])
        named = envelope["box_uid"]
    except (ValueError, KeyError, TypeError):
        # Missing or damaged: only a key file can open the box then.
        envelope, named = None, None
    total = len(box["items"])
    # Among the key files, the one that opens the most of this box (an outdated one
    # may still open an item or two restored from a backup).
    found, best = None, 0
    for uid, dek in keys:
        count = opened_by(box, uid, dek)
        if count > best:
            found, best = (uid, dek), count
    if found is not None and best < total:
        print(
            f"The key file opens {best} of {total} items of {box['name']}: it may be out of date.",
            file=sys.stderr,
        )
    elif found is None and any(uid == named for uid, _ in keys):
        print(f"The key file for {box['name']} is out of date.", file=sys.stderr)
    if best < total and envelope is not None:
        dek = try_passkeys(box, envelope, worked)
        if dek is not None and opened_by(box, named, dek) > best:
            found = (named, dek)
    if found is None:
        print(f"Skipped {box['name']}.", file=sys.stderr)
        return None
    box_uid, dek = found
    entries, damaged = [], 0
    for item in box["items"]:
        try:
            entries.append(open_item(item, dek, box_uid))
        except (WrongKey, ValueError, KeyError):
            damaged += 1
    if damaged == len(box["items"]):
        print(f"The key doesn't open {box['name']}.", file=sys.stderr)
        return None
    return box["name"], box_text(box, entries, damaged)


def ask(prompt):
    """A passkey, or "" at the end of input."""
    try:
        return getpass.getpass(prompt)
    except EOFError:
        return ""


def envelope_ok(envelope):
    """Whether the stored key looks whole, before anyone types a passkey for it."""
    try:
        return (
            len(base64.b64decode(envelope["salt"])) == 16
            and len(base64.b64decode(envelope["nonce"])) == 24
            and len(base64.b64decode(envelope["wrapped_dek"])) == 48
            and int(envelope["p"]) == 1
            and int(envelope["m"]) >= 8
            and int(envelope["t"]) >= 1
            and isinstance(envelope["box_uid"], str)
            and isinstance(envelope["alg"], str)
        )
    except Exception:
        return False


def try_passkeys(box, envelope, worked):
    if not envelope_ok(envelope):
        print(f"The stored key of {box['name']} is damaged: only its key file can open it.", file=sys.stderr)
        return None
    try:
        for passkey in worked:
            try:
                return box_key_from_passkey(envelope, passkey)
            except WrongKey:
                pass
        while True:
            passkey = ask(f"Passkey for {box['name']} (empty to skip): ")
            if passkey == "":
                return None
            try:
                dek = box_key_from_passkey(envelope, passkey)
            except WrongKey:
                print("That passkey doesn't open it.", file=sys.stderr)
                continue
            except UnicodeError:
                print("That passkey couldn't be read as text. Type it again.", file=sys.stderr)
                continue
            worked.insert(0, passkey)
            return dek
    except DamagedKey:
        print(f"The stored key of {box['name']} is damaged: only its key file can open it.", file=sys.stderr)
        return None


def open_box_path(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if not text.strip().startswith(BOX_PREFIX):
        raise SystemExit(f"{path} isn't a box file from an export.")
    name = os.path.splitext(os.path.basename(path))[0]
    while True:
        passkey = ask(f"Passkey for {name} (empty to stop): ")
        if passkey == "":
            return []
        try:
            return [(name, open_box_file(text, passkey))]
        except WrongKey:
            print("That passkey doesn't open it.", file=sys.stderr)


def main():
    # Box names and texts may hold any character, whatever the console's own encoding.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(
        description="Open an export of Secrets without any website."
    )
    parser.add_argument("file", help="a file from boxes/, or raw/vault.json")
    parser.add_argument(
        "--key-file",
        action="append",
        default=[],
        help="a box's key file, instead of its passkey (raw/vault.json only)",
    )
    parser.add_argument("--out", help="write one .txt file per box into this folder")
    args = parser.parse_args()

    if args.file.endswith(".json"):
        results = open_raw(args.file, args.key_file)
    else:
        if args.key_file:
            raise SystemExit("Key files open raw/vault.json, not box files.")
        results = open_box_path(args.file)

    if args.out:
        # Only for you: the files hold your secrets in plain text.
        os.makedirs(args.out, mode=0o700, exist_ok=True)
        taken = set()
        for name, text in results:
            safe = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "-", name).strip(" .") or "box"
            if RESERVED.match(safe.split(".")[0].rstrip()):
                safe = "_" + safe
            target, n = os.path.join(args.out, safe + ".txt"), 2
            while target.lower() in taken or os.path.lexists(target):
                target, n = os.path.join(args.out, f"{safe} ({n}).txt"), n + 1
            taken.add(target.lower())
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"Wrote {target}", file=sys.stderr)
    else:
        for i, (_, text) in enumerate(results):
            if i:
                print("\n" + "═" * 60 + "\n")
            print(text, end="")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
