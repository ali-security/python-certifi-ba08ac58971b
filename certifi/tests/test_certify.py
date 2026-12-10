import base64
import hashlib
import os
import re
import unittest

import certifi

# Roots distrusted after the e-Tugra security incident (CVE-2023-37920),
# keyed by the SHA-256 fingerprint of the DER-encoded certificate.
DISTRUSTED_ROOTS_SHA256 = {
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c":
        "E-Tugra Certification Authority",
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2":
        "E-Tugra Global Root CA RSA v3",
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13":
        "E-Tugra Global Root CA ECC v3",
}

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL
)

# GLOBALTRUST 2020 root, removed after the CA's long-running compliance
# incidents (CVE-2024-39689), keyed by the SHA-256 fingerprint of the
# DER-encoded certificate.
GLOBALTRUST_2020_SHA256 = (
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"
)

# eMudhra "emSign ECC Root CA - G3" root, removed from the bundle
# (CVE-2026-144304), keyed by the SHA-256 fingerprint of the DER-encoded
# certificate.
EMSIGN_ECC_ROOT_CA_G3_SHA256 = (
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
)


def _bundle_sha256_fingerprints():
    with open(certifi.where(), encoding="ascii") as f:
        bundle = f.read()
    blocks = PEM_CERT_RE.findall(bundle)
    assert blocks, "no certificates found in the CA bundle"
    return {
        hashlib.sha256(base64.b64decode("".join(block.split()))).hexdigest()
        for block in blocks
    }


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_etugra_roots_not_trusted(self) -> None:
        # CVE-2023-37920: a chain anchored at an e-Tugra root must not
        # validate against the bundle, so none of those roots may be in it.
        with open(certifi.where(), encoding="ascii") as f:
            bundle = f.read()
        blocks = PEM_CERT_RE.findall(bundle)
        assert blocks, "no certificates found in the CA bundle"
        trusted = set()
        for block in blocks:
            der = base64.b64decode("".join(block.split()))
            trusted.add(hashlib.sha256(der).hexdigest())
        found = sorted(
            name for fp, name in DISTRUSTED_ROOTS_SHA256.items() if fp in trusted
        )
        assert not found, "distrusted roots still in CA bundle: %s" % found
        assert "E-Tugra" not in certifi.contents()

    def test_globaltrust_2020_root_not_trusted(self) -> None:
        # CVE-2024-39689: a chain anchored at the GLOBALTRUST 2020 root must
        # not validate against the bundle, so that root may not be in it.
        trusted = _bundle_sha256_fingerprints()
        assert GLOBALTRUST_2020_SHA256 not in trusted, (
            "GLOBALTRUST 2020 root still in CA bundle"
        )
        assert "GLOBALTRUST 2020" not in certifi.contents()

    def test_emsign_ecc_root_ca_g3_not_trusted(self) -> None:
        # CVE-2026-144304: a chain anchored at the emSign ECC Root CA - G3
        # root must not validate against the bundle, so that root may not
        # be in it.
        trusted = _bundle_sha256_fingerprints()
        assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in trusted, (
            "emSign ECC Root CA - G3 root still in CA bundle"
        )
        assert "emSign ECC Root CA - G3" not in certifi.contents()
