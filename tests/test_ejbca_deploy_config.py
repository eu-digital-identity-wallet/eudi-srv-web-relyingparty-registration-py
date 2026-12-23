"""EJBCA deployment configuration.

- The Age Verification ("AV") certificate and end entity profiles (AV_CERTIFICATE_PROFILE,
  AV_END_ENTITY_PROFILE) and their use in the EJBCA enrollment body.
- The EJBCA Management CA (MANAGEMENT_CA): a missing or invalid file is reported and the
  certificate routes answer HTTP 500 before EJBCA is called.
- The p12 of the certificate routes carries the issuing CA chain returned by EJBCA
  (certificate_chain), not the Management CA (#56).

The database and EJBCA are mocked.
"""
import base64
import importlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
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
    monkeypatch.setattr(config, "naturalPersonCertificateProfile", None)
    monkeypatch.setattr(config, "naturalPersonEndEntityProfile", None)


def test_json_body_for_av_uses_the_av_profiles(profiles):
    body = ejbca_func.getJsonBody("csr", "Age Verification Issuer CA 01", "AV")

    assert body["certificate_profile_name"] == "AV_Certificate_Profile"
    assert body["end_entity_profile_name"] == "AV_End_Entity_Profile"
    assert body["certificate_authority_name"] == "Age Verification Issuer CA 01"


def test_json_body_for_other_countries_uses_the_default_profiles(profiles):
    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT")

    assert body["certificate_profile_name"] == "WRPAC_Certificate_Profile"
    assert body["end_entity_profile_name"] == "WRPAC_End_Entity_Profile"


# ---------------------------------------------------------------- natural person profiles (#50)

def test_natural_person_profiles_are_unset_by_default(monkeypatch, reload_ejbca_config):
    monkeypatch.delenv("NATURAL_PERSON_CERTIFICATE_PROFILE_NAME", raising=False)
    monkeypatch.delenv("NATURAL_PERSON_END_ENTITY_PROFILE_NAME", raising=False)

    config = reload_ejbca_config()

    assert config.naturalPersonCertificateProfile is None
    assert config.naturalPersonEndEntityProfile is None


def test_empty_natural_person_profiles_count_as_unset(monkeypatch, reload_ejbca_config):
    # docker/docker-compose.yml sets the variables to an empty string.
    monkeypatch.setenv("NATURAL_PERSON_CERTIFICATE_PROFILE_NAME", "")
    monkeypatch.setenv("NATURAL_PERSON_END_ENTITY_PROFILE_NAME", "")

    config = reload_ejbca_config()

    assert config.naturalPersonCertificateProfile is None
    assert config.naturalPersonEndEntityProfile is None


def test_natural_person_profiles_are_read_from_the_environment(monkeypatch, reload_ejbca_config):
    monkeypatch.setenv("NATURAL_PERSON_CERTIFICATE_PROFILE_NAME", "WRPAC_NCP_n_Certificate_Profile")
    monkeypatch.setenv("NATURAL_PERSON_END_ENTITY_PROFILE_NAME", "WRPAC_NCP_n_End_Entity_Profile")

    config = reload_ejbca_config()

    assert config.naturalPersonCertificateProfile == "WRPAC_NCP_n_Certificate_Profile"
    assert config.naturalPersonEndEntityProfile == "WRPAC_NCP_n_End_Entity_Profile"


@pytest.fixture
def natural_person_profiles(profiles, monkeypatch):
    config = ejbca_func.ejbca
    monkeypatch.setattr(config, "naturalPersonCertificateProfile", "NCP_n_Certificate_Profile")
    monkeypatch.setattr(config, "naturalPersonEndEntityProfile", "NCP_n_End_Entity_Profile")


def test_json_body_for_a_natural_person_uses_the_natural_person_profiles(natural_person_profiles):
    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT", naturalPerson=True)

    assert body["certificate_profile_name"] == "NCP_n_Certificate_Profile"
    assert body["end_entity_profile_name"] == "NCP_n_End_Entity_Profile"


def test_json_body_for_a_legal_person_keeps_the_default_profiles(natural_person_profiles):
    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT", naturalPerson=False)

    assert body["certificate_profile_name"] == "WRPAC_Certificate_Profile"
    assert body["end_entity_profile_name"] == "WRPAC_End_Entity_Profile"


def test_json_body_for_a_natural_person_without_natural_person_profiles_is_unchanged(profiles):
    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT", naturalPerson=True)

    assert body["certificate_profile_name"] == "WRPAC_Certificate_Profile"
    assert body["end_entity_profile_name"] == "WRPAC_End_Entity_Profile"


def test_natural_person_end_entity_profile_falls_back_to_the_default(natural_person_profiles, monkeypatch):
    monkeypatch.setattr(ejbca_func.ejbca, "naturalPersonEndEntityProfile", None)

    body = ejbca_func.getJsonBody("csr", "WRPAC Issuer CA - PT 01", "PT", naturalPerson=True)

    assert body["certificate_profile_name"] == "NCP_n_Certificate_Profile"
    assert body["end_entity_profile_name"] == "WRPAC_End_Entity_Profile"


def test_av_profiles_take_precedence_for_a_natural_person(natural_person_profiles):
    body = ejbca_func.getJsonBody("csr", "Age Verification Issuer CA 01", "AV", naturalPerson=True)

    assert body["certificate_profile_name"] == "AV_Certificate_Profile"
    assert body["end_entity_profile_name"] == "AV_End_Entity_Profile"


# ---------------------------------------------------------------- Management CA

def _certificate(subject, public_key, issuer, issuer_key):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(issuer_key, hashes.SHA256())
    )


def _self_signed_ca(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return key, _certificate(name, key.public_key(), name, key)


@pytest.fixture
def management_ca_pem(tmp_path):
    _, cert = _self_signed_ca("Test ManagementCA")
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


# ---------------------------------------------------------------- p12 CA chain (#56)

@pytest.fixture
def issuing_ca():
    """The CA that issues the WRPAC in EJBCA: not the Management CA."""
    return _self_signed_ca("Test WRPAC Issuer CA - PT 01")


@pytest.fixture
def ejbca_enroll(monkeypatch, management_ca_pem, issuing_ca):
    """Mock EJBCA's pkcs10enroll: issue the CSR's leaf with the issuing CA.

    chain(leaf, ca) builds the response's certificate_chain; None leaves it out.
    """
    ca_key, ca_cert = issuing_ca
    issued = {}
    monkeypatch.setattr(routes.ejbca, "managementCA", str(management_ca_pem[0]))
    monkeypatch.setattr(routes.ejbca, "cahost", "ejbca.test")
    monkeypatch.setattr(routes.db, "insert_access_certificate", lambda **kwargs: None)

    def mock(chain):
        def enroll(trust_manager, key_file, key_password, url, json_body, headers):
            csr = x509.load_pem_x509_csr(json_body["certificate_request"].encode())
            leaf = _certificate(csr.subject, csr.public_key(), ca_cert.subject, ca_key)
            issued["leaf"] = leaf
            body = {"certificate": _b64_der(leaf), "serial_number": format(leaf.serial_number, "x")}
            certificates = chain(leaf, ca_cert)
            if certificates is not None:
                body["certificate_chain"] = [_b64_der(cert) for cert in certificates]
            return _JsonResponse(body)

        monkeypatch.setattr(routes, "http_post_requests_with_custom_ssl_context", enroll)
        return issued

    return mock


class _JsonResponse:
    def __init__(self, body):
        self.body = body

    def json(self):
        return self.body


def _b64_der(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def _request_p12(client, route, extra_body):
    body = {"hash_pid": "hash-pid", "wrp_service_id": 21, "password": "p12-password", **extra_body}
    response = client.post(route, json=body)

    assert response.status_code == 200, response.get_json()
    p12 = base64.b64decode(response.get_json()["data"]["file_base64"])
    return pkcs12.load_key_and_certificates(p12, b"p12-password")


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
def test_p12_includes_the_issuing_ca_from_the_ejbca_chain(
        route, extra_body, client, fake_db, ejbca_enroll, issuing_ca, management_ca_pem):
    ejbca_enroll(lambda leaf, ca: [ca])
    _, ca_cert = issuing_ca

    key, leaf, additional_certs = _request_p12(client, route, extra_body)

    assert key is not None
    assert leaf.issuer == ca_cert.subject
    assert additional_certs == [ca_cert]
    assert management_ca_pem[1] not in additional_certs


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
def test_p12_does_not_repeat_the_leaf_returned_in_the_ejbca_chain(
        route, extra_body, client, fake_db, ejbca_enroll, issuing_ca):
    issued = ejbca_enroll(lambda leaf, ca: [leaf, ca])
    _, ca_cert = issuing_ca

    _, _, additional_certs = _request_p12(client, route, extra_body)

    assert issued["leaf"] not in additional_certs
    assert additional_certs == [ca_cert]


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
def test_p12_without_ejbca_chain_has_no_additional_certs_and_warns(
        route, extra_body, client, fake_db, ejbca_enroll, monkeypatch):
    ejbca_enroll(lambda leaf, ca: None)
    warnings = []
    monkeypatch.setattr(routes.logger, "warning", lambda message, **kwargs: warnings.append(message))

    key, leaf, additional_certs = _request_p12(client, route, extra_body)

    assert key is not None and leaf is not None
    assert additional_certs == []
    assert len(warnings) == 1
    assert "PT" in warnings[0] and "WRPAC Issuer CA - PT 01" in warnings[0]


# ---------------------------------------------------------------- routes pick the profile (#50)

NATURAL_PERSON_ENTITY = {
    "country": "PT",
    "identifier": [{"identifier": "123456789", "type": "http://data.europa.eu/eudi/id/TIN"}],
    "LegalPerson": None,
    "NaturalPerson": {"givenName": "Ana", "familyName": "Silva"},
}


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
@pytest.mark.parametrize("natural_person", [True, False])
def test_certificate_routes_request_the_profile_of_the_subject(
        route, extra_body, natural_person, client, fake_db, ejbca_enroll, natural_person_profiles, monkeypatch):
    if natural_person:
        monkeypatch.setattr(routes.db, "get_legal_entity_id", lambda provider_id: [NATURAL_PERSON_ENTITY])
    ejbca_enroll(lambda leaf, ca: [ca])
    bodies = []
    enroll = routes.http_post_requests_with_custom_ssl_context

    def recording_enroll(trust_manager, key_file, key_password, url, json_body, headers):
        bodies.append(json_body)
        return enroll(trust_manager, key_file, key_password, url, json_body, headers)

    monkeypatch.setattr(routes, "http_post_requests_with_custom_ssl_context", recording_enroll)

    _, leaf, _ = _request_p12(client, route, extra_body)

    expected = "NCP_n_Certificate_Profile" if natural_person else "WRPAC_Certificate_Profile"
    assert [body["certificate_profile_name"] for body in bodies] == [expected]
    has_organization = bool(leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME))
    assert has_organization is not natural_person
