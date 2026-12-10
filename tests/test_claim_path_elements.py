"""Claim path elements follow DCQL (OpenID4VP 1.0, §7) in /credential/create (#52).

An element of a claims path pointer is a string (object key), a non-negative
integer (array index) or null (all elements of an array). Anything else is
rejected with a 400. The accepted cases are regression tests: a rule such as
"each element must be a string" must not come back.

The round trip checks that null and 0 are stored, listed and signed into the
WRPRC (JSON and CBOR) as given. /wrp/check-intended-use is covered in
test_check_intended_use.py. The database is mocked.
"""
import json

import pytest

from app import RPR_routes as routes
from tests.test_intended_use_certificate import (  # noqa: F401 (fixtures)
    PID_META,
    client,
    fake_db,
    records,
    request_body,
    services,
    signed_cbor_claims,
    signed_claims,
    stored_intended_use,
    wrprc_key,
)
from tests.test_legacy_credential_rows import FakeConnection, FakeCursor

models = routes.db

ACCEPTED_PATHS = [
    ["nationalities", None],
    ["degrees", None, "type"],
    ["a", 0],
    ["addresses", 0, "street"],
]

REJECTED_PATHS = [
    ["a", -1],
    ["a", True],
    ["a", False],
    ["a", 1.5],
    ["a", {}],
    ["a", []],
    ["a", ["b"]],
]

ELEMENT_ERROR = "Each element in 'path' must be a string, a non-negative integer or null."


@pytest.fixture
def inserted(monkeypatch, fake_db):
    """The credentials /credential/create sends to the database."""
    calls = []

    def insert_credentials_with_claims(credentials, user_id):
        calls.append(credentials)
        return [3]

    monkeypatch.setattr(models, "insert_credentials_with_claims", insert_credentials_with_claims)
    return calls


def create(client, *paths):
    return client.post("/credential/create", json={
        "hash_pid": "hash-pid",
        "credentials": [{
            "format": "dc+sd-jwt",
            "meta": PID_META,
            "claims": [{"path": path} for path in paths],
        }],
    })


@pytest.mark.parametrize("path", ACCEPTED_PATHS, ids=json.dumps)
def test_dcql_path_is_accepted_and_stored_as_given(client, inserted, path):
    response = create(client, path)

    assert response.status_code == 201, response.get_data(as_text=True)
    (credential,), = inserted
    assert credential["paths"] == [json.dumps(path)]


@pytest.mark.parametrize("path", REJECTED_PATHS, ids=json.dumps)
def test_other_path_element_is_rejected(client, inserted, path):
    response = create(client, ["given_name"], path)

    assert response.status_code == 400
    body = response.get_json()
    assert (body["status"], body["code"], body["message"]) == ("error", 400, ELEMENT_ERROR)
    assert inserted == []


def test_stored_path_with_null_and_index_is_not_legacy():
    assert models.deserialize_stored_json(json.dumps(["a", None, 0]), list) == (["a", None, 0], False)


@pytest.mark.parametrize("route", ["/intended_use/certificate", "/intended_use/certificate_error"])
def test_null_and_index_round_trip_to_the_wrprc(
    client, inserted, services, stored_intended_use, monkeypatch, route
):
    path = ["degrees", None, "type", 0]

    # create
    assert create(client, path).status_code == 201
    (credential,), = inserted
    stored_path, = credential["paths"]

    # list
    monkeypatch.setattr(models, "conn", lambda: FakeConnection(FakeCursor(
        [(3, "dc+sd-jwt", json.dumps(PID_META), 4, stored_path)]
    )))
    response = client.post("/credential/list", json={"hash_pid": "hash-pid"})
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["data"]["credential"] == [{
        "credential_id": 3,
        "format": "dc+sd-jwt",
        "meta": PID_META,
        "claims": [{"claim_id": 4, "path": path}],
    }]

    # WRPRC
    stored_intended_use(json.dumps(PID_META), stored_path)
    response = client.post(route, json=request_body(route))
    assert response.status_code == 200, response.get_data(as_text=True)
    expected = [{"format": "dc+sd-jwt", "meta": PID_META, "claim": [{"path": path}]}]
    assert signed_claims(services)["credentials"] == expected
    assert signed_cbor_claims(services)["credentials"] == expected
