"""A security event is believed only when every check passes."""

from __future__ import annotations

import asyncio
import time

import grantor
import httpx
import jwt
import pytest
from core_support import CLIENT_ID, ISSUER, KID

DISABLED = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
SUB = "0d9b1a7e-1a62-4a0e-9b7a-1f0f2c3d4e5f"
JTI = "5b0c6a0e-7d0a-4b36-9f43-0c1b6a5b7c11"


@pytest.fixture
def post(signing_key):
    """An event as the issuer signs it, with anything overridable."""

    def _post(*, typ="secevent+jwt", kid=KID, key=None, drop=(), **claims):
        now = int(time.time())
        payload = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "iat": now,
            "toe": now,
            "jti": JTI,
            "events": {DISABLED: {}},
            "sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": SUB},
            **claims,
        }
        for name in drop:
            del payload[name]
        return jwt.encode(
            payload, key or signing_key[0], algorithm="RS256", headers={"kid": kid, "typ": typ}
        )

    return _post


@pytest.fixture
def verify(discovery, jwks):
    def _verify(raw):
        return grantor.verify_security_event(
            raw, discovery=discovery, audience=CLIENT_ID, jwks=jwks
        )

    return _verify


def test_an_event_says_what_happened_to_whom(verify, post):
    event = verify(post())
    assert (event.type, event.subject, event.jti) == ("account-disabled", SUB, JTI)
    assert abs(event.issued_at - time.time()) < 5
    assert event.data == {}


@pytest.mark.parametrize(("uri", "name"), grantor.EVENT_TYPES.items())
def test_each_type_has_the_consoles_name(verify, post, uri, name):
    event = verify(post(events={uri: {"reference": "order-42"}}))
    assert (event.type, event.data) == (name, {"reference": "order-42"})


def test_an_unknown_type_is_handed_over_by_its_uri(verify, post):
    assert verify(post(events={"https://example.com/new": {}})).type == "https://example.com/new"


def test_an_event_about_nobody_yet(verify, post):
    assert verify(post(drop=["sub_id"])).subject is None


def test_the_type_is_a_media_type(verify, post):
    assert verify(post(typ="application/SecEvent+JWT")).jti == JTI


@pytest.mark.parametrize("typ", ["JWT", "at+jwt", "logout+jwt", None])
def test_another_token_of_the_same_issuer_is_not_an_event(verify, post, typ):
    """Same key, same issuer, same audience: only the type tells them apart."""
    with pytest.raises(grantor.SecurityEventError) as refused:
        verify(post(typ=typ))
    assert refused.value.err == "invalid_request"


OTHER_SUB = {"format": "iss_sub", "iss": "https://other.api.grantor.id", "sub": SUB}


@pytest.mark.parametrize(
    ("changes", "err"),
    [
        ({"aud": "somebody-else"}, "invalid_audience"),
        ({"iss": "https://other.api.grantor.id"}, "invalid_issuer"),
        ({"kid": "unknown"}, "invalid_key"),
        ({"iat": int(time.time()) + 3600}, "authentication_failed"),
        ({"drop": ["jti"]}, "invalid_request"),
        ({"jti": ""}, "invalid_request"),
        ({"drop": ["iat"]}, "invalid_request"),
        ({"drop": ["aud"]}, "invalid_request"),
        ({"drop": ["events"]}, "invalid_request"),
        ({"events": {}}, "invalid_request"),
        ({"events": {DISABLED: {}, "https://example.com/x": {}}}, "invalid_request"),
        ({"events": [DISABLED]}, "invalid_request"),
        ({"events": {DISABLED: "x"}}, "invalid_request"),
        ({"sub_id": OTHER_SUB}, "invalid_request"),
        ({"sub_id": {"format": "email", "email": "a@b.co"}}, "invalid_request"),
        ({"sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": ""}}, "invalid_request"),
        ({"sub_id": SUB}, "invalid_request"),
        ({"sub_id": {"format": "opaque", "iss": ISSUER, "sub": SUB}}, "invalid_request"),
    ],
)
def test_one_thing_wrong_is_refused_with_the_rfcs_word(verify, post, jwks, changes, err):
    if err == "invalid_key":
        # A fresh key set was just read, so nothing goes to the issuer.
        jwks._miss_refetched_at = time.monotonic()
    raw = post(**changes)
    with pytest.raises(grantor.SecurityEventError) as refused:
        verify(raw)
    assert refused.value.err == err
    assert raw not in str(refused.value) and JTI not in str(refused.value)


def test_somebody_elses_signature(verify, post, rotated_key):
    with pytest.raises(grantor.SecurityEventError) as refused:
        verify(post(key=rotated_key[0]))
    assert refused.value.err == "authentication_failed"


@pytest.mark.parametrize("raw", ["", "not a token", "a.b.c"])
def test_not_a_token_at_all(verify, raw):
    with pytest.raises(grantor.SecurityEventError) as refused:
        verify(raw)
    assert refused.value.err == "invalid_request"


def test_an_algorithm_discovery_did_not_name_is_worth_another_try(post, jwks, discovery_payload):
    """The document is cached, and the issuer may have changed since."""
    document = grantor.parse_discovery_document(
        {**discovery_payload, "id_token_signing_alg_values_supported": ["ES256"]}, issuer=ISSUER
    )
    with pytest.raises(grantor.SecurityEventError) as refused:
        grantor.verify_security_event(post(), discovery=document, audience=CLIENT_ID, jwks=jwks)
    assert refused.value.err == "authentication_failed"


def test_both_clients_verify_for_their_own_id(discovery_payload, jwks, post):
    def serve(request):
        return httpx.Response(200, json=discovery_payload)

    transport = httpx.MockTransport(serve)
    options = {"client_id": CLIENT_ID}
    sync = grantor.GrantorClient(ISSUER, http=httpx.Client(transport=transport), **options)
    other = grantor.GrantorClient(ISSUER, http=httpx.Client(transport=transport), client_id="other")
    waiting = grantor.AsyncGrantorClient(
        ISSUER, http=httpx.AsyncClient(transport=transport), **options
    )
    raw = post()
    assert sync.verify_security_event(raw, jwks=jwks).jti == JTI
    assert asyncio.run(waiting.verify_security_event(raw, jwks=jwks)).jti == JTI
    with pytest.raises(grantor.SecurityEventError):
        other.verify_security_event(raw, jwks=jwks)
