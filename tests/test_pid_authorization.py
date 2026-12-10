"""GET /pid_authorization and POST /getpidoid4vp against a mocked verifier (#18).

The verifier (eudi-srv-web-verifier-endpoint) answers GET /ui/presentations/{id} with
200 and the wallet response once submitted, 400 {"error": "PresentationNotSubmitted"}
while pending or after timing out, and 404 for an unknown or cleaned-up id.
"""
import json

import pytest
import requests

from app import create_app
from app import RPR_routes as routes

PRESENTATION_ID = "550e8400-e29b-41d4-a716-446655440000"
SUBMITTED = {"vp_token": {"query_0": ["b64-device-response"]}}
NOT_SUBMITTED = {"error": "PresentationNotSubmitted"}


def verifier_response(status, body=None, text=None):
    response = requests.Response()
    response.status_code = status
    if body is not None:
        response._content = json.dumps(body).encode()
    else:
        response._content = (text or "").encode()
    return response


class FakeVerifier:
    """Stands in for requests.get: records the calls and answers with `result`,
    or raises it when it is an exception."""

    def __init__(self):
        self.result = verifier_response(200, SUBMITTED)
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def verifier(monkeypatch):
    fake = FakeVerifier()
    monkeypatch.setattr(routes.requests, "get", fake)
    monkeypatch.setattr(routes.cfgserv, "url_verifier", "verifier.test")
    return fake


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def pid_authorization(client, presentation_id=PRESENTATION_ID):
    query = {} if presentation_id is None else {"presentation_id": presentation_id}
    return client.get("/pid_authorization", query_string=query)


def getpidoid4vp(client, presentation_id=PRESENTATION_ID):
    query = {} if presentation_id is None else {"presentation_id": presentation_id}
    return client.post("/getpidoid4vp", query_string=query)


def assert_error(response, code, message):
    assert response.status_code == code
    assert response.get_json() == {"status": "error", "code": code, "message": message}


# --- /pid_authorization ---

def test_submitted_presentation_answers_success(client, verifier):
    response = pid_authorization(client)

    assert response.status_code == 200
    assert response.get_json() == {"message": {"message": "Sucess"}}


def test_pending_presentation_answers_202(client, verifier):
    verifier.result = verifier_response(400, NOT_SUBMITTED)

    response = pid_authorization(client)

    assert response.status_code == 202
    body = response.get_json()
    assert body["status"] == "pending"
    assert body["code"] == 202
    assert body["message"]


def test_unknown_presentation_id_answers_404(client, verifier):
    verifier.result = verifier_response(404)

    assert_error(pid_authorization(client), 404, "Invalid or expired presentation_id")


@pytest.mark.parametrize("exception", [
    requests.ConnectionError("connection refused"),
    requests.Timeout("read timed out"),
])
def test_unreachable_verifier_answers_502(client, verifier, exception):
    verifier.result = exception

    assert_error(pid_authorization(client), 502, "Verifier unavailable")


@pytest.mark.parametrize("result", [
    verifier_response(500, text="Internal Server Error"),
    verifier_response(400, {"error": "InvalidResponseCode"}),
    verifier_response(400, text="Bad Request"),
    verifier_response(200, text="<html>not json</html>"),
])
def test_verifier_error_answers_502(client, verifier, result):
    verifier.result = result

    assert_error(pid_authorization(client), 502, "Verifier error")


@pytest.mark.parametrize("presentation_id", [None, ""])
def test_missing_presentation_id_answers_400(client, verifier, presentation_id):
    assert_error(pid_authorization(client, presentation_id), 400, "Missing presentation_id")
    assert verifier.calls == []


def test_verifier_request_has_timeout_and_encoded_id(client, verifier):
    pid_authorization(client, "a/b?c")

    [(url, kwargs)] = verifier.calls
    assert url == "https://verifier.test/ui/presentations/a%2Fb%3Fc"
    assert kwargs["timeout"] == routes.EXTERNAL_HTTP_TIMEOUT


# --- /getpidoid4vp ---

def test_getpidoid4vp_validates_the_submitted_presentation(client, verifier, monkeypatch):
    validated = []

    def fake_validate(presentation):
        validated.append(presentation)
        return True, "The path value from presentation_submission is not valid."

    monkeypatch.setattr(routes, "validate_vp_token", fake_validate)

    getpidoid4vp(client)

    assert validated == [SUBMITTED]


def test_getpidoid4vp_pending_answers_409(client, verifier):
    verifier.result = verifier_response(400, NOT_SUBMITTED)

    assert_error(getpidoid4vp(client), 409, "Presentation not yet submitted")


def test_getpidoid4vp_unknown_presentation_id_answers_404(client, verifier):
    verifier.result = verifier_response(404)

    assert_error(getpidoid4vp(client), 404, "Invalid or expired presentation_id")


def test_getpidoid4vp_unreachable_verifier_answers_502(client, verifier):
    verifier.result = requests.Timeout("read timed out")

    assert_error(getpidoid4vp(client), 502, "Verifier unavailable")


def test_getpidoid4vp_verifier_error_answers_502(client, verifier):
    verifier.result = verifier_response(503, text="Service Unavailable")

    assert_error(getpidoid4vp(client), 502, "Verifier error")


@pytest.mark.parametrize("presentation_id", [None, ""])
def test_getpidoid4vp_missing_presentation_id_answers_400(client, verifier, presentation_id):
    assert_error(getpidoid4vp(client, presentation_id), 400, "Missing presentation_id")
    assert verifier.calls == []
