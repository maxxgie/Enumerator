import os
import tempfile

from scanner.core.config import validate_config
from scanner.core.crypto_store import (decrypt_file, encrypt_file,
                                       is_encrypted, load_key)
from scanner.platform.claim import Claim
from scanner.platform.register import register


def test_engagement_config_shape():
    cfg = validate_config({
        "scope": {"allow": ["client.com"]},
        "authorization": {"program": "p", "roots": ["client.com"]},
    })
    assert cfg.scope.allow == ["client.com"]
    assert cfg.authorization.roots == ["client.com"]
    assert cfg.settings.require_authorization is True
    assert cfg.settings.retention_days is None


def test_crypto_roundtrip():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    d = tempfile.mkdtemp()
    src = os.path.join(d, "a.txt")
    enc = os.path.join(d, "a.enc")
    dec = os.path.join(d, "a.out")
    open(src, "w", encoding="utf-8").write("hello")
    encrypt_file(src, enc)
    assert is_encrypted(enc)
    decrypt_file(enc, dec)
    assert open(dec, encoding="utf-8").read() == "hello"
    assert load_key()


def test_registration_without_credentials_is_manual():
    res = register(Claim(host="x.example.com", token="t"), "AWS S3")
    assert res.registered is False
    assert res.available is False


def test_retention_setting_present():
    cfg = validate_config({"settings": {"retention_days": 30}})
    assert cfg.settings.retention_days == 30