import itertools, secrets
import pytest
import shamir


def test_every_3_of_5_combination_recovers():
    key = secrets.token_bytes(32)
    pts = shamir.split_secret(key, 3, 5)
    for combo in itertools.combinations(pts, 3):
        assert shamir.recover_secret(list(combo)) == key


def test_4_and_5_shares_also_work():
    key = secrets.token_bytes(32)
    pts = shamir.split_secret(key, 3, 5)
    assert shamir.recover_secret(pts[:4]) == key
    assert shamir.recover_secret(pts) == key


def test_two_shares_do_not_recover():
    key = secrets.token_bytes(32)
    pts = shamir.split_secret(key, 3, 5)
    try:
        assert shamir.recover_secret(pts[:2]) != key
    except shamir.ShamirError:
        pass  # also acceptable: result out of range


def test_duplicate_index_rejected():
    pts = shamir.split_secret(secrets.token_bytes(32), 3, 5)
    with pytest.raises(shamir.ShamirError):
        shamir.recover_secret([pts[0], pts[0], pts[1]])


def test_string_roundtrip_and_threshold():
    key = secrets.token_bytes(32)
    s = shamir.split_to_strings(key, 3, 5)
    assert shamir.recover_from_strings([s[1], s[3], s[4]]) == key
    with pytest.raises(shamir.ShamirError):
        shamir.recover_from_strings(s[:2])


def test_checksum_detects_typo():
    s = shamir.split_to_strings(secrets.token_bytes(32), 3, 5)[0]
    bad = s[:10] + ("a" if s[10] != "a" else "b") + s[11:]
    with pytest.raises(shamir.ShamirError):
        shamir.decode_share(bad)


@pytest.mark.parametrize("bad", ["", "abc", "1-xyz-00", "99999-00-00", None])
def test_malformed(bad):
    with pytest.raises(shamir.ShamirError):
        shamir.decode_share(bad)


def test_shares_are_random_each_time():
    key = secrets.token_bytes(32)
    assert shamir.split_to_strings(key) != shamir.split_to_strings(key)
