#!/usr/bin/env python3
"""Resolve which byte order of an IRK matches an observed LE resolvable private address (RPA).

Pure Python (no third-party modules), encrypt-only AES-128. Read-only arithmetic:
it never touches Bluetooth state. Run with `python3 -I`.

Bluetooth Core Spec: ah(k, r) = e(k, r') mod 2^24, where e is AES-128 with the key byte string
taken most-significant octet first, r' holds the 24-bit prand in its least significant bits
(the other 104 bits are zero), and the result is the least significant 24 bits of the ciphertext.
This is exactly what Linux smp_ah()/smp_e() (net/bluetooth/smp.c) compute.

Usage:
    python3 -I tools/macos-irk-check.py --selftest
    python3 -I tools/macos-irk-check.py <irk-hex> <rpa>   # rpa like 70:81:94:0D:FB:AA

Example (the IRK exported from macOS/Windows and the device's current RPA):
    python3 -I tools/macos-irk-check.py 9B7D390AA610103405ADC857A33402EC 70:81:94:0D:FB:AA

Exit code 0 when a candidate resolved, 1 when none did, 2 on bad input.
"""
import sys

SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(value: int) -> int:
    value <<= 1
    return (value ^ 0x1B) & 0xFF if value & 0x100 else value


def _expand_key(key: bytes) -> list:
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for round_index in range(4, 44):
        temp = list(words[round_index - 1])
        if round_index % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[round_index // 4 - 1]
        words.append([words[round_index - 4][i] ^ temp[i] for i in range(4)])
    return words


def _shift_rows(state: list) -> None:
    state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]


def _mix_columns(state: list) -> None:
    for column in range(4):
        base = column * 4
        a0, a1, a2, a3 = state[base:base + 4]
        state[base + 0] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        state[base + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        state[base + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        state[base + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)


def aes128_encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt exactly one 16-byte block (ECB, no padding) with a 16-byte key."""
    if len(key) != 16 or len(block) != 16:
        raise ValueError("AES-128 needs a 16-byte key and a 16-byte block")
    schedule = _expand_key(key)
    state = [block[i] ^ schedule[i // 4][i % 4] for i in range(16)]
    for round_index in range(1, 11):
        state = [SBOX[b] for b in state]
        _shift_rows(state)
        if round_index < 10:
            _mix_columns(state)
        state = [state[i] ^ schedule[round_index * 4 + i // 4][i % 4] for i in range(16)]
    return bytes(state)


def parse_hex(text: str, expected_len: int, label: str) -> bytes:
    cleaned = "".join(ch for ch in text if ch not in ":-, \t\"'")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        raise SystemExit(f"{label}: not hexadecimal: {text!r}")
    if len(raw) != expected_len:
        raise SystemExit(f"{label}: expected {expected_len} bytes, got {len(raw)}")
    return raw


def ah(key: bytes, prand: bytes) -> bytes:
    """Bluetooth ah(): 24-bit hash of a 24-bit prand under a 16-byte key (MSB-first byte strings).

    Mirrors Linux smp_ah(): the 16-byte block holds prand in its least significant
    24 bits and zeros elsewhere (13 zero octets, then the 3 prand octets), and the
    least significant 24 bits of the ciphertext are the hash.
    """
    if len(prand) != 3:
        raise ValueError("prand must be 3 bytes")
    return aes128_encrypt_block(key, b"\x00" * 13 + prand)[13:16]


def resolve(irk: bytes, rpa: bytes) -> list:
    """Return the byte-order candidates of `irk` whose ah() reproduces the address hash."""
    prand, expected_hash = rpa[0:3], rpa[3:6]
    hits = []
    for label, candidate in (("as-is", irk), ("reversed", irk[::-1])):
        if ah(candidate, prand) == expected_hash:
            hits.append(label)
    return hits


def selftest() -> int:
    # FIPS-197 appendix C.1 known answer.
    ciphertext = aes128_encrypt_block(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff"))
    ok = ciphertext == bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    print("FIPS-197 C.1:", "ok" if ok else "FAILED")
    # Linux net/bluetooth/smp.c test_ah(): kernel arrays are little-endian (LSB first).
    irk_le = bytes([0x9b, 0x7d, 0x39, 0x0a, 0xa6, 0x10, 0x10, 0x34,
                    0x05, 0xad, 0xc8, 0x57, 0xa3, 0x34, 0x02, 0xec])
    rpa = bytes([0x70, 0x81, 0x94, 0x0d, 0xfb, 0xaa])  # prand 708194, hash 0dfbaa
    kernel_ok = ah(irk_le[::-1], rpa[0:3]) == rpa[3:6]
    print("Linux smp.c test_ah vector:", "ok" if kernel_ok else "FAILED")
    # Same vector through the public entry point: as-is order must NOT resolve,
    # the reversed (on-air) order must.
    hits = resolve(irk_le, rpa)
    print("resolve(irk-as-stored-by-kernel) ->", hits)
    return 0 if ok and kernel_ok and hits == ["reversed"] else 1


def main(argv: list) -> int:
    if len(argv) == 2 and argv[1] == "--selftest":
        return selftest()
    if len(argv) != 3:
        print(__doc__)
        return 2
    irk = parse_hex(argv[1], 16, "irk")
    rpa = parse_hex(argv[2], 6, "rpa")
    if rpa[0] & 0xC0 != 0x40:
        print(f"warning: first octet {rpa[0]:02X} is outside the RPA range 0x40-0x7F; "
              "the address is not resolvable private, so no IRK can be checked")
    hits = resolve(irk, rpa)
    if not hits:
        print("no candidate resolved the address (IRK belongs to another bond/device, "
              "or the address is not the device's current RPA)")
        return 1
    print("resolved with IRK bytes taken:", ", ".join(hits))
    if "as-is" in hits:
        print("=> the AES key string equals the stored bytes: this store keeps the IRK in "
              "big-endian (crypto) order, same as the Windows registry in BlueVein's model")
    if "reversed" in hits:
        print("=> the AES key string is the reverse of the stored bytes: this store keeps the IRK "
              "in on-air (little-endian) order, like BlueZ info files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
