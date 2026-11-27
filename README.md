# Corporate Emergency Vault - 3-of-5 Threshold Security System

Web application demonstrating **Shamir's Secret Sharing** (3-of-5). An AES-256-GCM encrypted vault can only be opened when any three of five board members submit their shares.

**Stack:** Python Flask REST API, SQLite, PyCryptodome (AES-GCM), HTML/CSS/JS frontend, deployable on Render.

## Run locally
```bash
pip install -r requirements.txt
python backend/app.py          # open http://localhost:5000
```
Demo accounts (override with env vars `ADMIN_PASSWORD`, `MEMBER1_PASSWORD` ... `MEMBER5_PASSWORD`):

| User | Default password |
|------|------------------|
| admin | `Admin@Vault2026` |
| member1 ... member5 | `Member1@Vault2026` ... `Member5@Vault2026` |

## Demo walkthrough
1. Log in as **admin**, click *Generate master key & shares*, download the 5 shares.
2. Log in (separate browser/profile or private window) as **member1**, paste share 1 -> "1 of 3".
3. Repeat as **member3** and **member5** -> the vault unlocks. Try with only two members -> denied.
4. As **admin**, run the *Security testing* panel and show the audit log.

## Without the website
`python demo_cli.py` shows split / recover / all 10 combinations in the terminal.

## Tests
```bash
python -m pytest tests -q
```

## Deploy on Render
1. Push this repo to GitHub.
2. Render -> New -> Blueprint (uses `render.yaml`) or Web Service with start command from `Procfile`.
3. Set `ADMIN_PASSWORD` and `MEMBER1..5_PASSWORD` in the dashboard. Keep **one worker**.
4. Add the GitHub and hosted links to the topic selection sheet.

## Structure
```
backend/   app.py shamir.py encryption.py authentication.py database.py security_tests.py
frontend/  index.html admin.html access.html css/ js/
tests/     test_shamir.py test_encryption.py test_attacks.py
docs/      threat_model.md  (+ report and slides)
```
Never commit real shares, keys, passwords or `.env` files. Use dummy vault data only.
