import pytest

from vault.client.vault_uri_parser import VaultUriParser


def test_parse_two_segment_uri() -> None:
    parser = VaultUriParser()

    ref = parser.parse("vault://bench-vault/bench-item")

    assert ref.vault_name == "bench-vault"
    assert ref.secret_name == "bench-item"  # noqa: S105


def test_parse_three_segment_uri_ignores_type() -> None:
    parser = VaultUriParser()

    ref = parser.parse("vault://bench-vault/bench-item/string")

    assert ref.vault_name == "bench-vault"
    assert ref.secret_name == "bench-item"  # noqa: S105


def test_parse_invalid_uri_raises() -> None:
    parser = VaultUriParser()

    try:
        parser.parse("vault://only-vault")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for malformed URI")


def test_parse_rejects_whitespace_uri() -> None:
    parser = VaultUriParser()

    with pytest.raises(ValueError, match="vault_uri cannot be null or whitespace"):
        parser.parse("   ")


def test_parse_rejects_invalid_prefix() -> None:
    parser = VaultUriParser()

    with pytest.raises(ValueError, match="must start with 'vault://'"):
        parser.parse("http://bench-vault/bench-secret")


def test_parse_rejects_too_many_segments() -> None:
    parser = VaultUriParser()

    with pytest.raises(ValueError, match="invalid vault URI format"):
        parser.parse("vault://a/b/c/d")
