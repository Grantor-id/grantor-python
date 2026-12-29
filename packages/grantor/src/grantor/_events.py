"""Verifying a security event the issuer posted (RFC 8417, RFC 8935).

**An event informs, and never authorizes.** Do not sign anybody in or skip a
check because one arrived.

The one check no other token here has is ``typ``: the issuer signs events with
the key that signs its ID and access tokens, and ``secevent+jwt`` in the header
is what keeps one of those from being posted at you as an event.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt

from ._discovery import DiscoveryDocument
from ._errors import TokenError
from ._tokens import (
    DEFAULT_JWKS_TTL_SECONDS,
    LEEWAY_SECONDS,
    JwksCache,
    _cache_for,
    decode_and_verify,
)

__all__ = [
    "EVENT_TYPES",
    "SECURITY_EVENT_REQUIRED_CLAIMS",
    "SecurityEvent",
    "SecurityEventError",
    "verify_security_event",
    "async_verify_security_event",
    "check_security_event_type",
]

_CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
_RISC = "https://schemas.openid.net/secevent/risc/event-type/"
_GRANTOR = "https://docs.grantor.id/events/"

#: The URI a token carries, to the short name the console uses.
EVENT_TYPES: Mapping[str, str] = {
    f"{_CAEP}credential-change": "credential-change",
    f"{_RISC}account-disabled": "account-disabled",
    f"{_RISC}account-enabled": "account-enabled",
    f"{_GRANTOR}account-created": "account-created",
    f"{_GRANTOR}phone-verified": "phone-verified",
    f"{_GRANTOR}code-message": "code-message",
}

#: No ``exp``: an event does not stop being true.
SECURITY_EVENT_REQUIRED_CLAIMS = ("iss", "aud", "iat", "jti", "events")

_TYP = "secevent+jwt"


class SecurityEventError(TokenError):
    """The token is not an event of this issuer for this client.

    ``err`` is the word RFC 8935 section 2.4 has you answer the issuer with.
    It tries again after ``invalid_key`` and ``authentication_failed``, and
    never after the others.
    """

    def __init__(self, reason: str, *, err: str) -> None:
        super().__init__(reason)
        self.err = err


@dataclass(frozen=True)
class SecurityEvent:
    """A verified event.

    ``type`` is the short name (``account-disabled``), or the URI itself for a
    type this version does not know: ignore those and answer 202.

    ``jti`` is the event's id and **repeats on a retry**. Store it in the same
    transaction as what you do about the event.
    """

    type: str
    jti: str
    #: Seconds since the epoch. Order by this, never by arrival.
    issued_at: int
    #: The person's ``sub``, as in their ID token. ``None`` where no account
    #: exists yet.
    subject: str | None = None
    #: What the event says, by type.
    data: Mapping[str, Any] = field(default_factory=dict, repr=False)
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)


def check_security_event_type(raw: str) -> None:
    """Refuse what does not even say it is an event. Reads the header alone,
    so it costs no request to the issuer."""
    try:
        typ = jwt.get_unverified_header(raw).get("typ")
    except jwt.PyJWTError:
        typ = None
    # A media type: case does not matter, and `application/` may be written.
    if not isinstance(typ, str) or typ.lower().removeprefix("application/") != _TYP:
        raise SecurityEventError("token is not a security event", err="invalid_request")


def _refused(exc: TokenError) -> SecurityEventError:
    cause = exc.__cause__
    if isinstance(cause, jwt.InvalidAudienceError):
        err = "invalid_audience"
    elif isinstance(cause, jwt.InvalidIssuerError):
        err = "invalid_issuer"
    elif isinstance(
        cause,
        (jwt.InvalidSignatureError, jwt.ImmatureSignatureError, jwt.InvalidAlgorithmError),
    ):
        # A clock behind the issuer's, or a discovery document read before the
        # issuer changed its algorithm: a retry can succeed.
        err = "authentication_failed"
    else:
        err = "invalid_request"
    return SecurityEventError(exc.reason, err=err)


def _event(
    raw: str, *, discovery: DiscoveryDocument, audience: str, key: Any, leeway: int
) -> SecurityEvent:
    try:
        claims = decode_and_verify(
            raw,
            key=key,
            algorithms=discovery.signing_algorithms,
            issuer=discovery.issuer,
            audience=audience,
            leeway=leeway,
            required_claims=SECURITY_EVENT_REQUIRED_CLAIMS,
        )
    except TokenError as exc:
        raise _refused(exc) from exc

    def malformed(what: str) -> SecurityEventError:
        return SecurityEventError(f"security event has no usable {what}", err="invalid_request")

    jti, events, about = claims["jti"], claims["events"], claims.get("sub_id")
    if not isinstance(jti, str) or not jti:
        raise malformed("jti")
    if not isinstance(events, Mapping) or len(events) != 1:
        raise malformed("events")
    ((uri, data),) = events.items()
    if not isinstance(data, Mapping):
        raise malformed("events")
    subject = None
    if about is not None:
        # Another issuer's `sub` would name somebody else here.
        if (
            not isinstance(about, Mapping)
            or about.get("format") != "iss_sub"
            or about.get("iss") != discovery.issuer
            or not isinstance(about.get("sub"), str)
            or not about["sub"]
        ):
            raise malformed("sub_id")
        subject = about["sub"]
    return SecurityEvent(
        type=EVENT_TYPES.get(uri, uri),
        jti=jti,
        issued_at=int(claims["iat"]),
        subject=subject,
        data=dict(data),
        claims=claims,
    )


def verify_security_event(
    raw: str,
    *,
    discovery: DiscoveryDocument,
    audience: str,
    jwks: JwksCache | None = None,
    client: httpx.Client | None = None,
    leeway: int = LEEWAY_SECONDS,
    jwks_ttl: float = DEFAULT_JWKS_TTL_SECONDS,
) -> SecurityEvent:
    """Verify the body of a delivery and return the event.

    ``audience`` is your ``client_id``. This checks the type, the signature,
    the issuer, the audience and that ``jti`` is there. **Whether you have
    handled that ``jti`` before is yours to check**: only you have a database.
    """
    check_security_event_type(raw)
    cache = jwks or _cache_for(discovery.jwks_uri, jwks_ttl)
    try:
        key = cache.signing_key(raw, client=client)
    except TokenError as exc:
        raise SecurityEventError(exc.reason, err="invalid_key") from exc
    return _event(raw, discovery=discovery, audience=audience, key=key.key, leeway=leeway)


async def async_verify_security_event(
    raw: str,
    *,
    discovery: DiscoveryDocument,
    audience: str,
    jwks: JwksCache | None = None,
    client: httpx.AsyncClient | None = None,
    leeway: int = LEEWAY_SECONDS,
    jwks_ttl: float = DEFAULT_JWKS_TTL_SECONDS,
) -> SecurityEvent:
    """:func:`verify_security_event`, without blocking the event loop."""
    check_security_event_type(raw)
    cache = jwks or _cache_for(discovery.jwks_uri, jwks_ttl)
    try:
        key = await cache.async_signing_key(raw, client=client)
    except TokenError as exc:
        raise SecurityEventError(exc.reason, err="invalid_key") from exc
    return _event(raw, discovery=discovery, audience=audience, key=key.key, leeway=leeway)
