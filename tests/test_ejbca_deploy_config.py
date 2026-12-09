"""EJBCA deployment configuration.

- The Age Verification ("AV") certificate and end entity profiles (AV_CERTIFICATE_PROFILE,
  AV_END_ENTITY_PROFILE) and their use in the EJBCA enrollment body.
- The EJBCA Management CA (MANAGEMENT_CA): a missing or invalid file is reported and the
  certificate routes answer HTTP 500 before EJBCA is called.

The database and EJBCA are mocked.
"""
import importlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import create_app
from app import RPR_routes as routes
from app import EJBCA_and_DB_func as ejbca_func
import app_config.EJBCA_config as ejbca_config_module

AV_CERTIFICATE_PROFILE_DEFAULT = "mDL_Reader_Auth_AgeV_ISO_18013-7"
AV_END_ENTITY_PROFILE_DEFAULT = "IACA_AgeV-mdocReader_ISO-18013-7"

CERTIFICATE_ROUTES = [
    ("/wallet_rp/certificate", {}),
    ("/wallet_rp/certificate_error", {"error_type": "invalid_signature"}),
]


# ---------------------------------------------------------------- AV profiles

@pytest.fixture
def reload_ejbca_config(monkeypatch):
    """Reload EJBCA_config under the test's environment; restore it afterwards."""
    def reload():
        return importlib.reload(ejbca_config_module).EJBCA_Config

    yield reload
    monkeypatch.undo()
    importlib.reload(ejbca_config_module)


def test_av_profiles_default_to_the_original_values(monkeypatch, reload_ejbca_config):
    monkeypatch.delenv("AV_CERTIFICATE_PROFILE", raising=False)
    monkeypatch.delenv("AV_END_ENTITY_PROFILE", raising=False)

    config = reload_ejbca_config()

    assert config.avCertificateProfile == AV_CERTIFICATE_PROFILE_DEFAULT
    assert config.avEndEntityProfile == AV_END_ENTITY_PROFILE_DEFAULT


def test_av_profiles_are_read_from_the_environment(monkeypatch, reload_ejbca_config):
    monkeypatch.setenv("AV_CERTIFICATE_PROFILE", "Custom_AV_Certificate_Profile")
    monkeypatch.setenv("AV_END_ENTITY_PROFILE", "Custom_AV_End_Entity_Profile")

    config = reload_ejbca_config()

    assert config.avCertificateProfile == "Custom_AV_Certificate_Profile"
    assert config.avEndEntityProfile == "Custom_AV_End_Entity_Profile"


def test_management_ca_is_read_from_MANAGEMENT_CA(monkeypatch, reload_ejbca_config):
    monkeypatch.setenv("MANAGEMENT_CA", "/app/EJBCA/ManagementCA.pem")

    assert reload_ejbca_config().managementCA == "/app/EJBCA/ManagementCA.pem"


@pytest.fixture
def profiles(monkeypatch):
    config = ejbca_func.ejbca
    monkeypatch.setattr(config, "certificateProfileName", "WRPAC_Certificate_Profile")
    monkeypatch.setattr(config, "endEntityProfileName", "WRPAC_End_Entity_Profile")
    monkeypatch.setattr(config, "avCertificateProfile", "AV_Certificate_Profile")
    monkeypatch.setattr(config, "avEndEntityProfile", "AV_End_Entity_Profile")


def test_json_body_for_av_uses_the_av_profiles(profiles):
    body = ejbca_func.getJsonBody("csr", "Age Verification Issuer CA 01", "AV")

    assert body["certificate_profile_name"] == "AV_Certificate_Profile"
    assert body["end_entity_profile_name"] == "AV_End_Entity_Profile"
    assert body["certificate_authority_name"] == "Age Verification Issuer CA 01"


def test_json_body_for_other_countries_uses_the_default_profiles(profiles):
    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT")

    assert body["certificate_profile_name"] == "WRPAC_Certificate_Profile"
    assert body["end_entity_profile_name"] == "WRPAC_End_Entity_Profile"


# ---------------------------------------------------------------- Management CA

@pytest.fixture
def management_ca_pem(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test ManagementCA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "ManagementCA.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path, cert


def test_valid_management_ca_is_loaded(management_ca_pem):
    path, cert = management_ca_pem

    assert ejbca_func.getTrustManagerOfCACertificate(str(path)) == cert


@pytest.mark.parametrize("make_path", [
    pytest.param(lambda tmp_path: None, id="not-configured"),
    pytest.param(lambda tmp_path: str(tmp_path / "missing.pem"), id="file-not-found"),
    pytest.param(lambda tmp_path: str(tmp_path), id="directory"),
    pytest.param(lambda tmp_path: _write(tmp_path / "invalid.pem", b"not a certificate"), id="invalid-pem"),
])
def test_unusable_management_ca_returns_none_and_logs(make_path, tmp_path, monkeypatch):
    errors = []
    monkeypatch.setattr(ejbca_func.logger, "error", lambda message, **kwargs: errors.append(message))

    assert ejbca_func.getTrustManagerOfCACertificate(make_path(tmp_path)) is None
    assert len(errors) == 1
    assert errors[0].startswith("TrustedCA Error:")


def _write(path, content):
    path.write_bytes(content)
    return str(path)


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture
def fake_db(monkeypatch):
    db = routes.db
    monkeypatch.setattr(db, "check_user", lambda hash_pid: 7)
    monkeypatch.setattr(db, "check_wrp_service", lambda wrp_service_id: 7)
    monkeypatch.setattr(db, "get_wrp_service_id", lambda wrp_service_id: [{
        "wrp_service_id": 21,
        "wrp_id": 31,
        "wrp_service_trade_name": "Test Service",
        "supportURI": ["https://rp.test/support"],
    }])
    monkeypatch.setattr(db, "get_wrp_id", lambda wrp_id: [{"provider_id": 41}])
    monkeypatch.setattr(db, "get_legal_entity_id", lambda provider_id: [{
        "country": "PT",
        "identifier": [{"identifier": "123456789", "type": "http://data.europa.eu/eudi/id/VATIN"}],
        "LegalPerson": {"legalName": ["Test Lda"]},
        "NaturalPerson": None,
    }])


@pytest.fixture
def ejbca_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(routes, "http_post_requests_with_custom_ssl_context",
                        lambda *args, **kwargs: calls.append(args))
    monkeypatch.setattr(routes.ejbca, "cahost", "ejbca.test")
    return calls


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
@pytest.mark.parametrize("management_ca", ["missing", "invalid"])
def test_unusable_management_ca_is_500_and_ejbca_is_not_called(
        route, extra_body, management_ca, client, fake_db, ejbca_calls, tmp_path, monkeypatch):
    if management_ca == "missing":
        path = str(tmp_path / "missing.pem")
    else:
        path = _write(tmp_path / "invalid.pem", b"not a certificate")
    monkeypatch.setattr(routes.ejbca, "managementCA", path)

    body = {"hash_pid": "hash-pid", "wrp_service_id": 21, "password": "p12-password", **extra_body}
    response = client.post(route, json=body)

    assert response.status_code == 500
    assert response.get_json() == {
        "status": "error",
        "code": 500,
        "message": "EJBCA Management CA certificate is not available.",
    }
    assert ejbca_calls == []
