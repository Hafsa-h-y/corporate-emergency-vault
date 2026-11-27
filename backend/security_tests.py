"""Scripted security experiments (used by the Security Testing page and pytest).
Each experiment runs against a throw-away demo key, never the real vault."""
import itertools
import shamir
import encryption as enc

SAMPLE = b"CONFIDENTIAL DEMO DOCUMENT - merger plan, offshore account list, recovery codes."


def _try_open(share_strings, nonce, ct, tag, threshold=3):
    """Return (opened: bool, reason: str)."""
    try:
        key = shamir.recover_from_strings(share_strings, threshold)
    except shamir.ShamirError as e:
        return False, str(e)
    try:
        enc.decrypt_vault(key, nonce, ct, tag)
        return True, "Vault unlocked"
    except enc.DecryptionError as e:
        return False, str(e)


def _forge(share, delta=1):
    """Attacker alters the value AND recomputes the (non-secret) checksum."""
    x, y = shamir.decode_share(share)
    return shamir.encode_share((x, (y + delta) % shamir.PRIME))


def run_crypto_scenarios():
    key = enc.generate_master_key()
    nonce, ct, tag = enc.encrypt_vault(key, SAMPLE)
    sh = shamir.split_to_strings(key, 3, 5)
    out = []

    def add(name, expected_open, result):
        opened, reason = result
        out.append({"name": name,
                    "expected": "Vault unlocks" if expected_open else "Access denied",
                    "actual": "Vault unlocks" if opened else "Access denied",
                    "detail": reason, "passed": opened == expected_open})

    add("1 share", False, _try_open(sh[:1], nonce, ct, tag))
    add("2 shares", False, _try_open(sh[:2], nonce, ct, tag))
    add("3 valid shares (1,2,3)", True, _try_open(sh[:3], nonce, ct, tag))
    add("3 valid shares (1,3,5)", True, _try_open([sh[0], sh[2], sh[4]], nonce, ct, tag))
    add("4 valid shares", True, _try_open(sh[:4], nonce, ct, tag))
    add("5 valid shares", True, _try_open(sh, nonce, ct, tag))
    combos = list(itertools.combinations(range(5), 3))
    ok_all = all(_try_open([sh[i] for i in c], nonce, ct, tag)[0] for c in combos)
    add(f"All {len(combos)} possible 3-member combinations", True,
        (ok_all, "every combination recovers the key" if ok_all else "a combination failed"))
    add("Garbage / malformed share", False, _try_open([sh[0], sh[1], "not-a-share"], nonce, ct, tag))
    add("Duplicate share submitted twice", False, _try_open([sh[0], sh[0], sh[1]], nonce, ct, tag))
    tampered = sh[2][:-12] + ("0" if sh[2][-12] != "0" else "1") + sh[2][-11:]
    add("One share modified (typo / corruption)", False, _try_open([sh[0], sh[1], tampered], nonce, ct, tag))
    add("Forged share (value changed, checksum recomputed)", False,
        _try_open([sh[0], sh[1], _forge(sh[2])], nonce, ct, tag))
    bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
    add("Ciphertext modified in storage", False, _try_open(sh[:3], nonce, bad_ct, tag))
    other = shamir.split_to_strings(enc.generate_master_key(), 3, 5)
    add("Shares mixed from two different vaults", False,
        _try_open([sh[0], sh[1], other[2]], nonce, ct, tag))
    return out
