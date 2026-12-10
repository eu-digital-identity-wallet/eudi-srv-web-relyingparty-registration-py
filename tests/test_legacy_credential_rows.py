"""Rows stored by old versions of /credential/create and /provided_attestation/create (#51).

Old versions stored claim.path and credential/provided_attestation.meta as given
(e.g. path "$.address", meta "pid"), not as JSON arrays/objects. The lists must
return them as stored, marked "legacy", without failing the whole list; the
access certificate (WRPAC) routes must refuse them with a 422. The registration
certificate (WRPRC) cases are in test_intended_use_certificate.py.

The database connection is mocked: the cursor returns the rows of the query.
The WRPAC success case reuses the EJBCA mocks of test_ejbca_deploy_config.py.
"""
import json

import pytest

from app import create_app
from app import RPR_routes as routes
from tests.test_ejbca_deploy_config import (  # noqa: F401 (fixtures)
    CERTIFICATE_ROUTES,
    _request_p12,
    ejbca_enroll,
    fake_db,
    issuing_ca,
    management_ca_pem,
)

models = routes.db

# The real model, before fake_db replaces it.
REAL_GET_WRP_SERVICE_ID = models.get_wrp_service_id

PID_META = {"vct_values": ["urn:eudi:pid:1"]}

# (stored text, why it is legacy)
LEGACY_PATHS = [
    "$.address",        # JSONPath text: not JSON
    "given_name",       # bare name: not JSON
    '"address"',        # JSON, but a string
    "42",               # JSON, but a number
    '{"a": 1}',         # JSON, but an object
    "[]",               # JSON array, but empty
    "",                 # empty
]
LEGACY_METAS = [
    "pid",              # not JSON
    '"pid"',            # JSON, but a string
    "42",               # JSON, but a number
    '["vct"]',          # JSON, but an array
    "",                 # empty
]


class FakeCursor:
    def __init__(self, rows):
        self.rows = rows
        self.queries = []

    def execute(self, query, params=None):
        self.queries.append((query, params))

    def fetchall(self):
        return list(self.rows)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor

    def close(self):
        pass


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture
def db_rows(monkeypatch):
    """Rows the mocked database returns; tests fill the list in."""
    rows = []
    monkeypatch.setattr(models, "conn", lambda: FakeConnection(FakeCursor(rows)))
    monkeypatch.setattr(models, "check_user", lambda hash_pid: 7)
    monkeypatch.setattr(models, "check_wrp_service", lambda wrp_service_id: 7)
    return rows


def listed(client, route, name):
    response = client.post(route, json={"hash_pid": "hash-pid"})
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()["data"][name]


# --- the helper -----------------------------------------------------------------

@pytest.mark.parametrize("stored, expected", [
    (json.dumps(["address", "street"]), ["address", "street"]),
    ('["a",0,null]', ["a", 0, None]),
])
def test_valid_path_is_decoded(stored, expected):
    assert models.deserialize_stored_json(stored, list) == (expected, False)


@pytest.mark.parametrize("stored", [json.dumps(PID_META), "{}"])
def test_valid_meta_is_decoded(stored):
    assert models.deserialize_stored_json(stored, dict) == (json.loads(stored), False)


@pytest.mark.parametrize("stored", LEGACY_PATHS + [None])
def test_legacy_path_is_returned_as_stored(stored):
    assert models.deserialize_stored_json(stored, list) == (stored, True)


@pytest.mark.parametrize("stored", LEGACY_METAS + [None])
def test_legacy_meta_is_returned_as_stored(stored):
    assert models.deserialize_stored_json(stored, dict) == (stored, True)


def test_deserialize_json_still_raises_on_invalid_json():
    """check_intended_use (#55) relies on it."""
    with pytest.raises(ValueError):
        models.deserialize_json("$.address")


# --- /credential/list -----------------------------------------------------------

def test_credential_list_with_only_valid_rows_is_unchanged(client, db_rows):
    db_rows.append((1, "dc+sd-jwt", json.dumps(PID_META), 10, json.dumps(["given_name"])))

    assert listed(client, "/credential/list", "credential") == [{
        "credential_id": 1,
        "format": "dc+sd-jwt",
        "meta": PID_META,
        "claims": [{"claim_id": 10, "path": ["given_name"]}],
    }]


@pytest.mark.parametrize("legacy_path", LEGACY_PATHS)
def test_credential_list_marks_a_legacy_path(client, db_rows, legacy_path):
    db_rows.extend([
        (1, "dc+sd-jwt", json.dumps(PID_META), 10, json.dumps(["given_name"])),
        (1, "dc+sd-jwt", json.dumps(PID_META), 11, legacy_path),
        (2, "mso_mdoc", json.dumps({"doctype_value": "eu.europa.ec.eudi.pid.1"}), 12, json.dumps(["family_name"])),
    ])

    first, second = listed(client, "/credential/list", "credential")

    assert first["legacy"] is True
    assert first["meta"] == PID_META
    assert first["claims"] == [
        {"claim_id": 10, "path": ["given_name"]},
        {"claim_id": 11, "path": legacy_path, "legacy": True},
    ]
    assert "legacy" not in second
    assert second["claims"] == [{"claim_id": 12, "path": ["family_name"]}]


@pytest.mark.parametrize("legacy_meta", LEGACY_METAS)
def test_credential_list_marks_a_legacy_meta(client, db_rows, legacy_meta):
    db_rows.extend([
        (1, "dc+sd-jwt", legacy_meta, 10, json.dumps(["given_name"])),
        (2, "dc+sd-jwt", json.dumps(PID_META), None, None),
    ])

    first, second = listed(client, "/credential/list", "credential")

    assert first == {
        "credential_id": 1,
        "format": "dc+sd-jwt",
        "meta": legacy_meta,
        "legacy": True,
        "claims": [{"claim_id": 10, "path": ["given_name"]}],
    }
    assert second == {"credential_id": 2, "format": "dc+sd-jwt", "meta": PID_META, "claims": []}


def test_credential_without_claims_is_not_legacy(client, db_rows):
    """LEFT JOIN claim: a credential without claims comes with cl.id and cl.path NULL."""
    db_rows.append((1, "dc+sd-jwt", json.dumps(PID_META), None, None))

    assert listed(client, "/credential/list", "credential") == [
        {"credential_id": 1, "format": "dc+sd-jwt", "meta": PID_META, "claims": []}
    ]


# --- /list_claim ----------------------------------------------------------------

@pytest.mark.parametrize("legacy_path", LEGACY_PATHS)
def test_list_claim_marks_a_legacy_path(client, db_rows, legacy_path):
    db_rows.extend([
        (10, 1, json.dumps(["given_name"])),
        (11, 1, legacy_path),
    ])

    assert listed(client, "/list_claim", "claim") == [
        {"claim_id": 10, "credential_id": 1, "path": ["given_name"]},
        {"claim_id": 11, "credential_id": 1, "path": legacy_path, "legacy": True},
    ]


# --- /provided_attestation/list -------------------------------------------------

@pytest.mark.parametrize("legacy_meta", LEGACY_METAS)
def test_provided_attestation_list_marks_a_legacy_meta(client, db_rows, legacy_meta):
    db_rows.extend([
        (1, "dc+sd-jwt", json.dumps(PID_META)),
        (2, "dc+sd-jwt", legacy_meta),
    ])

    assert listed(client, "/provided_attestation/list", "provided_attestation") == [
        {"provided_attestation_id": 1, "format": "dc+sd-jwt", "meta": PID_META},
        {"provided_attestation_id": 2, "format": "dc+sd-jwt", "meta": legacy_meta, "legacy": True},
    ]


# --- WRPAC: /wallet_rp/certificate(_error) ---------------------------------------

def wrp_service_row(pa_meta, pa_id=61, pa_format="dc+sd-jwt"):
    """A get_wrp_service_id row of service 21 with provided attestation pa_id
    (None: no provided attestation, the LEFT JOIN gives pa.* NULL)."""
    return (
        21, "Test Service", "svc-1", 0,
        31, 41, "Test WRP",
        "https://rp.test/support", "https://uri.etsi.org/19475/Entitlement/Service_Provider",
        None,
        "en", "A test service",
        None, None,
        pa_id, pa_format, pa_meta,
    )


def test_wrp_service_without_provided_attestations_is_not_legacy(db_rows):
    db_rows.append(wrp_service_row(None, pa_id=None, pa_format=None))

    [service] = models.get_wrp_service_id(21)

    assert service["provides_attestations"] == []


@pytest.mark.parametrize("route, extra_body", CERTIFICATE_ROUTES)
def test_wrpac_without_provided_attestations_is_issued(
        route, extra_body, client, fake_db, db_rows, ejbca_enroll, monkeypatch):
    monkeypatch.setattr(models, "get_wrp_service_id", REAL_GET_WRP_SERVICE_ID)
    db_rows.append(wrp_service_row(None, pa_id=None, pa_format=None))
    ejbca_enroll(lambda leaf, ca: [ca])

    key, leaf, _ = _request_p12(client, route, extra_body)  # asserts HTTP 200

    assert key is not None and leaf is not None


@pytest.mark.parametrize("route, extra", [
    ("/wallet_rp/certificate", {}),
    ("/wallet_rp/certificate_error", {"error_type": "invalid_signature"}),
])
@pytest.mark.parametrize("legacy_meta", ["pid", "42"])
def test_wrpac_with_a_legacy_provided_attestation_is_422(client, db_rows, monkeypatch, route, extra, legacy_meta):
    db_rows.append(wrp_service_row(legacy_meta))

    def must_not_be_called(*args):
        raise AssertionError("the certificate must not be built")

    monkeypatch.setattr(models, "get_wrp_id", must_not_be_called)

    body = {"hash_pid": "hash-pid", "wrp_service_id": 21, "password": "secret", **extra}
    response = client.post(route, json=body)

    assert response.status_code == 422, response.get_data(as_text=True)
    message = response.get_json()["message"]
    assert message.startswith("Provided attestation 61: meta is stored in a legacy format")
    assert repr(legacy_meta) in message


def test_wrp_service_with_a_valid_provided_attestation_is_decoded(db_rows):
    db_rows.append(wrp_service_row(json.dumps(PID_META)))

    [service] = models.get_wrp_service_id(21)

    assert service["provides_attestations"] == [{"format": "dc+sd-jwt", "meta": PID_META}]
