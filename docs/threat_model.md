# Threat Model - Corporate Emergency Vault (3-of-5)

**Asset:** the vault document, protected by a 256-bit AES-GCM master key.
**Design:** the key is split with Shamir's scheme; any 3 of 5 board members can rebuild it.

| # | Threat | Countermeasure | Residual risk |
|---|--------|----------------|---------------|
| 1 | One or two shares stolen | Shamir is information-theoretically secure below threshold | None for the key itself |
| 2 | Three shares stolen | Shares held by different people; each member authenticates; audit log | Full compromise (inherent limit of any 3-of-5 scheme) |
| 3 | Typo / corrupted share | 32-bit checksum in share format; AES-GCM tag catches wrong keys | - |
| 4 | Forged share (attacker recomputes checksum) | AES-GCM authentication fails, request cleared and logged | - |
| 5 | Duplicate share submission | Rejected by index and by member identity | - |
| 6 | Member submits another member's share | Share N only accepted from logged-in member N | Member with two shares colluding is outside the model |
| 7 | Modified ciphertext in DB | AES-GCM tag verification fails | Attacker can destroy (not read) data |
| 8 | Unauthenticated access | Session auth + role checks (401/403) | - |
| 9 | Password guessing | PBKDF2 hashing, lockout after 5 failures (5 min) | Distributed guessing |
| 10 | Server memory dump while reconstructing | Key rebuilt in RAM only, discarded right after decrypt | A compromised server defeats any scheme |
| 11 | XSS / clickjacking | Strict CSP, no inline JS, textContent rendering, X-Frame-Options DENY | - |
| 12 | CSRF | SameSite=Strict cookies, JSON-only API | - |
| 13 | Weak randomness | `secrets` module (OS CSPRNG) for key and polynomial coefficients | - |

## Key management
- **Generation:** `secrets.token_bytes(32)` on the admin request.
- **Distribution:** shown once to the admin, downloaded per member, never stored server-side.
- **Storage:** only the encrypted vault, nonce and tag are in SQLite.
- **Revocation / rotation:** re-initialising the vault creates a new key and new shares; all old shares become useless.

## Known limitations (be honest in the demo)
- Reconstruction happens on a server, which is trusted for that moment. A real deployment would reconstruct on an offline machine or use threshold decryption.
- Shamir implementation is educational; use an audited library (Trezor `shamir-mnemonic`, SLIP-0039) in production.
- Demo accounts use default passwords unless env vars are set. Change them before deploying.
- Pending-request state is in memory, so the app must run with a single worker process.
