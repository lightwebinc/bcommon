"""Cross-check testdata/vectors/groupseal-v1.json in Python.

An implementation in another language, with coincurve (libsecp256k1) and
cryptography (OpenSSL) alone, reproduces every seal and every open of the
Go vectors. Usage: python3 check.py ../../testdata/vectors/groupseal-v1.json
"""
import json
import struct
import sys

from coincurve import PrivateKey, PublicKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DOMAIN = b"bcommon group seal v1"


def info(ctx):
    hall = ctx["hall"].encode()
    return (DOMAIN + bytes([len(hall)]) + hall + bytes.fromhex(ctx["originHex"])
            + bytes.fromhex(ctx["groupHex"]) + struct.pack(">I", ctx["epoch"]))


def key_nonce(z, ex, r, inf):
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=ex + r, info=inf).derive(z)
    return AESGCM(okm[:32]), okm[32:]


def seal(e, r, ctx, aad, pt):
    ex = PrivateKey(e).public_key.format()[1:]
    z = PublicKey(r).multiply(e).format()[1:]
    aead, nonce = key_nonce(z, ex, r, info(ctx))
    return ex + aead.encrypt(nonce, pt, aad or None)


def open_(d, ctx, aad, env):
    if len(env) <= 48 or len(env) > 48 + 4096:
        return None
    ex = env[:32]
    try:
        point = PublicKey(b"\x02" + ex)
    except ValueError:
        return None
    z = point.multiply(d).format()[1:]
    aead, nonce = key_nonce(z, ex, PrivateKey(d).public_key.format(), info(ctx))
    try:
        return aead.decrypt(nonce, env[32:], aad or None)
    except Exception:
        return None


def main(path):
    v = json.load(open(path))
    bad = 0
    for s in v["seals"]:
        got = seal(bytes.fromhex(s["ephemeralHex"]), bytes.fromhex(s["receivingHex"]),
                   s["context"], bytes.fromhex(s["aadHex"]), bytes.fromhex(s["plaintextHex"]))
        ok = got.hex() == s["envelopeHex"]
        bad += not ok
        print(("ok  " if ok else "BAD ") + "seal: " + s["name"] + f" ({len(got)} bytes)")
    for o in v["opens"]:
        got = open_(bytes.fromhex(o["receivingPrivHex"]), o["context"],
                    bytes.fromhex(o["aadHex"]), bytes.fromhex(o["envelopeHex"]))
        want = None if o["refusal"] else bytes.fromhex(o["plaintextHex"])
        ok = got == want
        bad += not ok
        print(("ok  " if ok else "BAD ") + "open: " + o["name"]
              + (" (refused)" if got is None else ""))
    print(f"{len(v['seals'])} seals, {len(v['opens'])} opens, {bad} disagree")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
