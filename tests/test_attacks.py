"""End-to-end attack tests against the Flask API + scripted crypto scenarios."""
import pytest
import app as vault_app
import security_tests


@pytest.fixture()
def clients():
    vault_app.init()
    vault_app.reset_pending()
    def make(user, pw):
        c = vault_app.app.test_client()
        r = c.post("/api/login", json={"username": user, "password": pw})
        assert r.status_code == 200
        return c
    admin = make("admin", "Admin@Vault2026")
    shares = {s["member"]: s["share"] for s in
              admin.post("/api/admin/initialize", json={}).get_json()["shares"]}
    members = {n: make(f"member{n}", f"Member{n}@Vault2026") for n in range(1, 6)}
    return admin, members, shares


def submit(members, shares, n, share=None):
    return members[n].post("/api/access/submit", json={"share": share or shares[n]})


def test_all_scripted_scenarios_pass():
    results = security_tests.run_crypto_scenarios()
    assert results and all(r["passed"] for r in results), [r for r in results if not r["passed"]]


def test_one_and_two_shares_denied(clients):
    _, m, s = clients
    assert submit(m, s, 1).get_json()["unlocked"] is False
    assert submit(m, s, 2).get_json()["unlocked"] is False


def test_three_members_unlock_any_combo(clients):
    _, m, s = clients
    for n in (1, 3):
        submit(m, s, n)
    r = submit(m, s, 5).get_json()
    assert r["unlocked"] is True and "CONFIDENTIAL" in r["document"]


def test_state_wiped_after_unlock(clients):
    _, m, s = clients
    for n in (2, 4, 5):
        submit(m, s, n)
    assert m[1].get("/api/access/status").get_json()["received"] == 0


def test_duplicate_submission_rejected(clients):
    _, m, s = clients
    submit(m, s, 1)
    assert submit(m, s, 1).status_code == 409


def test_cannot_submit_someone_elses_share(clients):
    _, m, s = clients
    assert submit(m, s, 1, share=s[2]).status_code == 403


def test_invalid_share_rejected(clients):
    _, m, s = clients
    assert submit(m, s, 1, share="garbage").status_code == 400


def test_unauthenticated_denied():
    c = vault_app.app.test_client()
    assert c.post("/api/access/submit", json={"share": "x"}).status_code == 401
    assert c.get("/api/vault/info").status_code == 401


def test_member_cannot_use_admin_endpoints(clients):
    _, m, _ = clients
    assert m[1].post("/api/admin/initialize").status_code == 403
    assert m[1].get("/api/admin/logs").status_code == 403


def test_admin_cannot_submit_shares(clients):
    a, _, s = clients
    assert a.post("/api/access/submit", json={"share": s[1]}).status_code == 403


def test_login_lockout():
    c = vault_app.app.test_client()
    for _ in range(5):
        c.post("/api/login", json={"username": "member3", "password": "wrong"})
    r = c.post("/api/login", json={"username": "member3", "password": "Member3@Vault2026"})
    assert r.status_code == 401
    import authentication
    authentication._fails.clear()
