"""Receiving security events (RFC 8935).

    # urls.py
    from grantor_django.events import receive

    path("grantor/events", receive)

    # settings.py
    GRANTOR_EVENT_HANDLER = "accounts.grantor.on_event"

Register the address, and pick the events, on the application's page in the
console. The handler is given a verified :class:`grantor.SecurityEvent` and
runs inside a transaction: 202 is answered only once that has committed, and
if the handler raises, nothing is kept and the issuer tries again.

**An event informs, and never authorizes.** End sessions when an account is
disabled; never sign anybody in because of an event.

**The same event can arrive twice.** ``event.jti`` repeats on a retry, and this
library ships no table, so the handler stores it beside what it does:

    def on_event(event):
        _, new = SeenEvent.objects.get_or_create(jti=event.jti)
        if new and event.type == "account-disabled":
            end_sessions_of(event.subject)
"""

from __future__ import annotations

import logging

from django.core.exceptions import ImproperlyConfigured, RequestDataTooBig
from django.db import transaction
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.utils.module_loading import import_string
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from grantor import (
    DiscoveryError,
    SecurityEvent,
    SecurityEventError,
    discover,
    verify_security_event,
)

from . import conf

__all__ = ["receive"]

logger = logging.getLogger("grantor_django")

CONTENT_TYPE = "application/secevent+jwt"
#: Far above any event, far below what is worth parsing from a stranger.
MAX_BYTES = 32 * 1024


def _refuse(err: str, description: str) -> JsonResponse:
    """RFC 8935 section 2.4."""
    return JsonResponse({"err": err, "description": description}, status=400)


@csrf_exempt
@require_POST
def receive(request: HttpRequest) -> HttpResponse:
    """The address you register in the console."""
    if not conf.get("GRANTOR_ENABLED"):
        raise Http404
    path = conf.get("GRANTOR_EVENT_HANDLER")
    if not path:
        raise ImproperlyConfigured("GRANTOR_EVENT_HANDLER must name the function events are for")
    handler = import_string(path)

    if request.content_type != CONTENT_TYPE:
        return _refuse("invalid_request", f"send the event as {CONTENT_TYPE}")
    try:
        body = request.body
        raw = body.decode("ascii").strip() if len(body) <= MAX_BYTES else ""
    except (RequestDataTooBig, UnicodeDecodeError):
        raw = ""
    if not raw:
        return _refuse("invalid_request", "the body is not a security event")

    http = conf.http_client()
    ttl = conf.get("GRANTOR_JWKS_CACHE_SECONDS")
    try:
        event: SecurityEvent = verify_security_event(
            raw,
            discovery=discover(conf.issuer(), client=http, ttl=ttl),
            audience=conf.client_id(),
            client=http,
            jwks_ttl=ttl,
        )
    except SecurityEventError as exc:
        logger.warning("security event refused: %s", exc.reason)
        return _refuse(exc.err, exc.reason)
    except DiscoveryError as exc:
        # Ours to fix, not the event's: any answer but 202 is tried again.
        logger.warning("security event not checked: %s", exc)
        return HttpResponse(status=503)

    with transaction.atomic():
        handler(event)
    return HttpResponse(status=202)
