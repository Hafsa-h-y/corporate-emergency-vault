"""Phase 2 demo: run Shamir 3-of-5 in the terminal (no website needed).
    python demo_cli.py
"""
import itertools, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "backend"))
import shamir, encryption as enc

key = enc.generate_master_key()
print("Master key :", key.hex())
shares = shamir.split_to_strings(key, 3, 5)
for i, s in enumerate(shares, 1):
    print(f"Share {i}: {s[:30]}...")

print("\nAll 3-member combinations:")
for combo in itertools.combinations(range(5), 3):
    ok = shamir.recover_from_strings([shares[i] for i in combo]) == key
    print("  members", [i + 1 for i in combo], "->", "UNLOCKED" if ok else "FAILED")

print("\nOnly 2 shares:")
try:
    print("  recovered:", shamir.recover_from_strings(shares[:2]))
except shamir.ShamirError as e:
    print("  DENIED -", e)

nonce, ct, tag = enc.encrypt_vault(key, b"Top secret board document")
print("\nDecrypted with recovered key:",
      enc.decrypt_vault(shamir.recover_from_strings(shares[1::2] + [shares[0]]), nonce, ct, tag))
