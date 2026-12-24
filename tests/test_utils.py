from app.utils import UNKNOWN, hash_secret, normalize_str, sanitize_identity, sanitize_input


def test_sanitize_input_removes_terminal_escapes_and_nul():
    assert sanitize_input("\x1b[31mls\x1b[0m\x00 -la") == "ls -la"


def test_normalize_str_accepts_bytes_and_none():
    assert normalize_str(b"whoami") == "whoami"
    assert normalize_str(None) == ""


def test_sanitize_identity_replaces_control_characters():
    assert sanitize_identity("root\r\nfake\x00") == "root__fake"


def test_sanitize_identity_limits_length_and_names_empty_values():
    assert sanitize_identity("a" * 100) == "a" * 64
    assert sanitize_identity("") == UNKNOWN


def test_hash_secret_is_stable_and_does_not_contain_the_secret():
    digest = hash_secret("hunter2")

    assert digest == hash_secret("hunter2")
    assert digest != hash_secret("hunter3")
    assert len(digest) == 32
    assert "hunter2" not in digest
    assert hash_secret("") == UNKNOWN
