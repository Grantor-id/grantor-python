"""The receiver: 202 only for a verified event whose handling was kept."""

from __future__ import annotations

import time

import django
import jwt
import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import Client
from grantor_django import conf

ISSUER = "https://acme.api.grantor.id"
CREATED = "https://docs.grantor.id/events/account-created"
JTI = "5b0c6a0e-7d0a-4b36-9f43-0c1b6a5b7c11"
SUB = "0d9b1a7e-1a62-4a0e-9b7a-1f0f2c3d4e5f"

pytestmark = pytest.mark.django_db(transaction=True)

seen: list = []


def on_event(event):
    get_user_model().objects.create(username=event.jti)
    seen.append(event)


def on_event_broken(event):
    get_user_model().objects.create(username=event.jti)
    raise RuntimeError("no")


async def on_event_async(event):
    seen.append(event)


class AsyncWithoutSayingSo:
    def __call__(self, event):
        return on_event_async(event)


on_event_disguised = AsyncWithoutSayingSo()


@pytest.fixture(autouse=True)
def handler(settings):
    seen.clear()
    settings.GRANTOR_EVENT_HANDLER = f"{__name__}.on_event"


@pytest.fixture
def signed(keypair, issuer):
    def _signed(typ="secevent+jwt", **claims):
        payload = {
            "iss": ISSUER,
            "aud": "acme-web",
            "iat": int(time.time()),
            "jti": JTI,
            "events": {CREATED: {}},
            "sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": SUB},
            **claims,
        }
        headers = {"kid": "test-key-1", "typ": typ}
        return jwt.encode(payload, keypair[0], algorithm="RS256", headers=headers)

    return _signed


def deliver(raw, content_type="application/secevent+jwt", **kwargs):
    # As a stranger's server posts it: no cookie, no CSRF token.
    client = Client(enforce_csrf_checks=True, **kwargs)
    return client.post("/grantor/events", data=raw, content_type=content_type)


def limit():
    from grantor_django.events import MAX_BYTES

    return MAX_BYTES


def kept():
    return get_user_model().objects.filter(username=JTI).count()


def test_a_verified_event_reaches_the_handler(signed):
    response = deliver(signed())
    assert (response.status_code, response.content) == (202, b"")
    assert [(event.type, event.subject) for event in seen] == [("account-created", SUB)]
    assert kept() == 1


@pytest.mark.parametrize(
    ("changes", "err"),
    [
        ({"typ": "JWT"}, "invalid_request"),
        ({"aud": "acme-admin"}, "invalid_audience"),
        ({"iss": "https://other.api.grantor.id"}, "invalid_issuer"),
    ],
)
def test_anything_else_is_refused_and_never_reaches_it(signed, changes, err, caplog):
    raw = signed(**changes)
    response = deliver(raw)
    assert response.status_code == 400
    assert response.json()["err"] == err
    assert seen == []
    assert raw not in caplog.text and JTI not in caplog.text


@pytest.mark.parametrize("raw", ["", "x" * (32 * 1024 + 1), b"\xff\xfe"])
def test_a_body_that_is_no_event(issuer, raw):
    response = deliver(raw)
    assert (response.status_code, response.json()["err"]) == (400, "invalid_request")


def test_a_body_too_large_is_not_read_even_when_it_is_signed(signed):
    assert deliver(signed(padding="x" * limit())).status_code == 400
    assert seen == []


def test_a_form_is_not_an_event(signed):
    assert deliver(signed(), content_type="application/jwt").status_code == 400
    assert seen == []


def test_a_handler_that_fails_keeps_nothing_and_is_tried_again(signed, settings):
    settings.GRANTOR_EVENT_HANDLER = f"{__name__}.on_event_broken"
    assert deliver(signed(), raise_request_exception=False).status_code == 500
    assert kept() == 0


@pytest.mark.parametrize("name", ["on_event_async", "on_event_disguised"])
def test_an_async_handler_never_ran_so_it_is_not_a_202(signed, settings, name):
    settings.GRANTOR_EVENT_HANDLER = f"{__name__}.{name}"
    assert deliver(signed(), raise_request_exception=False).status_code == 500
    assert seen == []


@pytest.mark.skipif(django.VERSION < (5, 1), reason="the middleware came with 5.1")
def test_the_issuer_is_not_sent_to_a_login_page(signed, settings):
    settings.MIDDLEWARE = [
        *settings.MIDDLEWARE,
        "django.contrib.auth.middleware.LoginRequiredMiddleware",
    ]
    assert deliver(signed()).status_code == 202


def test_junk_costs_the_issuer_no_request(issuer, monkeypatch):
    def asked():
        raise AssertionError("asked the issuer")

    monkeypatch.setattr("grantor_django.conf.http_client", asked)
    assert deliver("a.b.c").status_code == 400


def test_an_issuer_that_cannot_be_read_is_not_a_refusal(signed, issuer):
    raw = signed()
    issuer["discovery"]["issuer"] = "https://somebody.else"
    assert deliver(raw).status_code == 503


def test_only_a_post(issuer):
    assert Client().get("/grantor/events").status_code == 405


def test_it_does_not_exist_while_the_integration_is_off(signed, settings):
    settings.GRANTOR_ENABLED = False
    assert deliver(signed()).status_code == 404
    assert seen == []


def test_no_handler_is_a_mistake_and_not_a_202(signed, settings):
    settings.GRANTOR_EVENT_HANDLER = None
    with pytest.raises(ImproperlyConfigured):
        deliver(signed())


@pytest.mark.parametrize(
    "path", ["nowhere", "nowhere.at_all", f"{__name__}.JTI", f"{__name__}.on_event_async", 7]
)
def test_a_handler_that_is_none_is_said_at_boot(settings, path):
    assert conf.check_configuration() == []
    settings.GRANTOR_EVENT_HANDLER = path
    assert any("GRANTOR_EVENT_HANDLER" in problem for problem in conf.check_configuration())


def test_a_handler_needs_the_client_id_events_name(settings):
    settings.GRANTOR_CLIENT_ID = ""
    assert any("needs GRANTOR_CLIENT_ID" in problem for problem in conf.check_configuration())
