"""GET /wrp/check-intended-use compares claim_path and credential_meta as JSON values (#55).

The database connection is mocked: the cursor returns (c.meta, cl.path) rows as the
registration stores them (serialize_json, i.e. json.dumps with spaces). The WRPRC
signing key is generated in a temporary directory.
"""
import base64
import json
import re
from urllib.parse import urlencode

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import create_app
from app import RPR_routes as routes

ROUTE = "/wrp/check-intended-use"
IDENTIFIER = "VATPT-123456789"

PID_META = {"vct_values": ["urn:eudi:pid:1"], "doctype_value": "eu.europa.ec.eudi.pid.1"}
GIVEN_NAME = ["given_name"]


class FakeCursor:
    """Returns the (meta, path) rows. Like the database, a `c.meta = %s` or
    `cl.path = %s` condition in the query compares the stored text."""

    TEXT_COLUMNS = {"c.meta": 0, "cl.path": 1}

    def __init__(self, rows):
        self.rows = rows
        self.queries = []
        self.result = []

    def execute(self, query, params=None):
        self.queries.append((query, params))
        conditions = re.findall(r"AND\s+([\w.]+)\s*=\s*%s", query)
        values = dict(zip(conditions, (params or ())[1:]))
        self.result = [
            row for row in self.rows
            if all(row[i] == values[col] for col, i in self.TEXT_COLUMNS.items() if col in values)
        ]

    def fetchall(self):
        return list(self.result)

    def fetchone(self):
        return self.result[0] if self.result else None


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture(autouse=True)
def wrprc_key(tmp_path, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    key_path = tmp_path / "wrprc_key.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    monkeypatch.setattr(routes.cfgserv, "wrprc_privateKey", str(key_path))


@pytest.fixture
def db_rows(monkeypatch):
    """Rows (meta, path) the mocked database returns; tests fill the list in."""
    rows = []
    cursor = FakeCursor(rows)
    monkeypatch.setattr(routes.db, "conn", lambda: FakeConnection(cursor))
    return Rows(rows, cursor)


class Rows:
    def __init__(self, rows, cursor):
        self.rows = rows
        self.cursor = cursor

    def add(self, meta, path):
        """Store a row the way the registration does (serialize_json)."""
        self.rows.append((json.dumps(meta), json.dumps(path)))

    def add_raw(self, meta, path):
        self.rows.append((meta, path))


def check(client, **params):
    query = {"identifier": IDENTIFIER, "credential_format": "dc+sd-jwt", **params}
    return client.get(f"{ROUTE}?{urlencode(query)}")


def payload(response):
    assert response.status_code == 200, response.get_data(as_text=True)
    jws = json.loads(response.get_data(as_text=True))
    data = jws["payload"]
    return json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))


# --- the cases from the issue -------------------------------------------------

def test_json_as_stored_with_spaces_matches(client, db_rows):
    db_rows.add(PID_META, GIVEN_NAME)
    response = check(client, claim_path=json.dumps(GIVEN_NAME), credential_meta=json.dumps(PID_META))
    assert payload(response) is True


def test_compact_json_matches(client, db_rows):
    db_rows.add(PID_META, GIVEN_NAME)
    compact = {"separators": (",", ":")}
    response = check(
        client,
        claim_path=json.dumps(GIVEN_NAME, **compact),
        credential_meta=json.dumps(PID_META, **compact),
    )
    assert payload(response) is True


def test_meta_keys_in_another_order_match(client, db_rows):
    db_rows.add(PID_META, GIVEN_NAME)
    reordered = json.dumps(dict(reversed(list(PID_META.items()))))
    assert reordered != json.dumps(PID_META)
    response = check(client, credential_meta=reordered, claim_path='["given_name"]')
    assert payload(response) is True


def test_different_path_does_not_match(client, db_rows):
    db_rows.add(PID_META, GIVEN_NAME)
    response = check(client, claim_path='["family_name"]', credential_meta=json.dumps(PID_META))
    assert payload(response) is False


def test_meta_and_path_must_match_on_the_same_row(client, db_rows):
    other_meta = {"vct_values": ["urn:eudi:other:1"]}
    db_rows.add(PID_META, ["family_name"])
    db_rows.add(other_meta, GIVEN_NAME)
    response = check(client, claim_path=json.dumps(GIVEN_NAME), credential_meta=json.dumps(PID_META))
    assert payload(response) is False


def test_without_json_filters_any_row_matches(client, db_rows):
    db_rows.add_raw(None, None)
    assert payload(check(client)) is True


def test_no_rows_is_false(client, db_rows):
    assert payload(check(client, claim_path='["given_name"]')) is False


def test_sql_no_longer_compares_meta_or_path_as_text(client, db_rows):
    db_rows.add(PID_META, GIVEN_NAME)
    check(client, claim_path='["given_name"]', credential_meta=json.dumps(PID_META))
    (query, params), = db_rows.cursor.queries
    assert "c.meta =" not in query
    assert "cl.path =" not in query
    assert params == (IDENTIFIER, "dc+sd-jwt")


def test_null_stored_path_does_not_match_a_requested_path(client, db_rows):
    db_rows.add_raw(json.dumps(PID_META), None)
    response = check(client, claim_path='["given_name"]')
    assert payload(response) is False


# --- rows stored before claim paths were JSON (#51) ---------------------------

def test_legacy_string_path_does_not_crash(client, db_rows):
    db_rows.add_raw(json.dumps(PID_META), "given_name")
    response = check(client, claim_path='["given_name"]')
    assert payload(response) is False


def test_legacy_row_is_skipped_and_a_valid_row_still_matches(client, db_rows):
    db_rows.add_raw(json.dumps(PID_META), "given_name")
    db_rows.add(PID_META, GIVEN_NAME)
    response = check(client, claim_path='["given_name"]')
    assert payload(response) is True


# --- DCQL claims path pointers: string, non-negative integer, null (#52) -------

@pytest.mark.parametrize("path", [
    ["nationalities", None],
    ["degrees", None, "type"],
    ["addresses", 0, "street"],
])
def test_dcql_path_with_null_or_index_matches(client, db_rows, path):
    db_rows.add(PID_META, path)
    response = check(client, claim_path=json.dumps(path), credential_meta=json.dumps(PID_META))
    assert payload(response) is True


# --- invalid input -> 400 (error_invalid, not signed) -------------------------

CLAIM_PATH_ERROR = (
    "Invalid 'claim_path'. Expected a non-empty JSON array of strings, non-negative integers or nulls."
)
META_ERROR = "Invalid 'credential_meta'. Expected a JSON object."


@pytest.mark.parametrize("param, value, message", [
    ("claim_path", "[given_name", CLAIM_PATH_ERROR),
    ("claim_path", "given_name", CLAIM_PATH_ERROR),
    ("claim_path", "null", CLAIM_PATH_ERROR),
    ("claim_path", "[]", CLAIM_PATH_ERROR),
    ("claim_path", '{"a": 1}', CLAIM_PATH_ERROR),
    # elements that are not a string, a non-negative integer or null (#52)
    ("claim_path", '["a", -1]', CLAIM_PATH_ERROR),
    ("claim_path", '["a", true]', CLAIM_PATH_ERROR),
    ("claim_path", '["a", false]', CLAIM_PATH_ERROR),  # would equal a stored 0 in Python
    ("claim_path", '["a", 1.5]', CLAIM_PATH_ERROR),
    ("claim_path", '["a", {}]', CLAIM_PATH_ERROR),
    ("claim_path", '["a", []]', CLAIM_PATH_ERROR),
    ("claim_path", '["a", ["b"]]', CLAIM_PATH_ERROR),
    ("credential_meta", '{"vct_values": ', META_ERROR),
    ("credential_meta", "[]", META_ERROR),
    ("credential_meta", '"x"', META_ERROR),
    ("credential_meta", "null", META_ERROR),
])
def test_invalid_json_parameter_is_rejected(client, db_rows, param, value, message):
    response = check(client, **{param: value})
    assert response.status_code == 400
    assert response.get_json() == {"status": "error", "code": 400, "message": message}
    assert db_rows.cursor.queries == []


@pytest.mark.parametrize("param", ["claim_path", "credential_meta"])
def test_empty_parameter_means_absent(client, db_rows, param):
    db_rows.add(PID_META, GIVEN_NAME)
    assert payload(check(client, **{param: ""})) is True
