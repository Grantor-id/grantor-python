"""Settings, read in one place and checked at boot.

The whole configuration is four required strings. Everything else — every
endpoint — comes from the issuer's discovery document, because transcribing
endpoints into a configuration is how a configuration goes stale while still
looking correct.

The Django system check registered in :mod:`grantor_django.apps` runs
:func:`check_configuration` at startup, so a missing setting is a refusal to
boot rather than a traceback at somebody's first sign-in — by which time the
person looking at the error is not the person who can fix it.
"""

from __future__ import annotations

from inspect import iscoroutinefunction
from typing import Any

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

__all__ = [
    "REQUIRED_SETTINGS",
    "get",
    "issuer",
    "client_id",
    "client_secret",
    "callback_base_url",
    "scope",
    "subject_field",
    "check_configuration",
]

# Always required: the issuer is the one string this library cannot work out.
REQUIRED_SETTINGS = ("GRANTOR_ISSUER",)

# Required only by the session-login half, and therefore only when this
# project actually mounts `grantor_django.urls`. A resource server or an
# admin has no callback of its own, and demanding one would refuse to boot a
# consumer that is using the library entirely correctly.
SESSION_LOGIN_SETTINGS = ("GRANTOR_CLIENT_ID", "GRANTOR_CALLBACK_BASE_URL")

_DEFAULTS: dict[str, Any] = {
    # Deploy the code first, turn it on later. A project rolling Grantor out
    # behind a flag has the app installed and the URLs mounted before any
    # client id exists, and refusing to boot until it does would make the
    # dark deploy impossible — which is the whole point of a dark deploy.
    # While this is False the sign-in views answer 404, because a route that
    # is not enabled does not exist rather than existing and erroring.
    "GRANTOR_ENABLED": True,
    "GRANTOR_CLIENT_SECRET": None,
    "GRANTOR_SCOPE": "openid profile email",
    "GRANTOR_AUTH_METHOD": "client_secret_basic",
    # Where ``sub`` lives on the host project's own models. A dotted path
    # relative to the user model, so ``"profile.grantor_sub"`` reaches
    # through a related object. The library never ships a migration for a
    # table it does not own — a library that demands its own user table is
    # one that cannot be adopted incrementally.
    "GRANTOR_SUBJECT_FIELD": "grantor_sub",
    # Refusing an unknown subject is the safe default, and it is what the
    # implementation this was extracted from does. Provisioning on first
    # sight is legitimate — a resource server with no signup of its own
    # wants exactly that — but a library that does it unasked would create
    # accounts in projects whose signup policy lives somewhere else.
    "GRANTOR_CREATE_UNKNOWN_USERS": False,
    # When the browser application lives on a different origin from this
    # Django project — an SPA talking to an API, which is one of the two
    # shapes Django projects actually come in — set this to its base URL.
    # `next` is then a path relative to it, and the safety check becomes
    # "a path, and only a path" rather than "same host as this request".
    "GRANTOR_FRONTEND_BASE_URL": None,
    "GRANTOR_LOGIN_REDIRECT_URL": "/",
    "GRANTOR_LOGOUT_REDIRECT_URL": "/",
    # Where a failed sign-in lands, with ``?grantor_error=<code>``. The code
    # is from the normalized vocabulary and is safe to show; nothing about
    # claims or tokens travels with it.
    "GRANTOR_ERROR_REDIRECT_URL": None,
    # The query parameter a failure arrives under. Configurable because a
    # project adopting this library already has a front end reading some
    # name, and making it change one is a worse trade than making this a
    # setting.
    "GRANTOR_ERROR_PARAM": "grantor_error",
    # The query parameter `start` reads a destination from. Same reasoning
    # as the error parameter: an adopter's front end already builds this
    # URL, and making them change it is a worse trade than a setting.
    "GRANTOR_NEXT_PARAM": "next",
    # How a signed-in person is remembered. Default: Django's session.
    # A project that issues its own cookies — a JWT pair for an SPA, say —
    # points this at a callable `(request, response, user, tokens)` and
    # keeps its own scheme. Sessions are not the only way to be signed in,
    # and a library that insisted on them could not be adopted by half the
    # projects that want it.
    "GRANTOR_ESTABLISH_SESSION": None,
    "GRANTOR_POST_LOGOUT_REDIRECT_URI": None,
    "GRANTOR_TXN_COOKIE_NAME": "grantor_txn",
    "GRANTOR_TXN_MAX_AGE": 600,
    "GRANTOR_ID_TOKEN_COOKIE_NAME": "grantor_id_token",
    "GRANTOR_COOKIE_SECURE": None,  # None → the opposite of DEBUG
    # `Lax` is right for nearly everybody and is what the callback needs:
    # it arrives as a top-level cross-site redirect, which `Strict` strips.
    #
    # It is a setting rather than a constant because this library explicitly
    # supports a browser application on another origin
    # (`GRANTOR_FRONTEND_BASE_URL`), and that is exactly the shape that ends
    # up needing `None` with `Secure`. Cheaper as a setting now than as a
    # breaking change after 1.0.
    "GRANTOR_COOKIE_SAMESITE": "Lax",
    "GRANTOR_TIMEOUT": 15.0,
    # How long a discovery document **and its key set** are reused. The name
    # is the one the consumers already use, so adopting this library is a
    # code change and not a configuration migration.
    #
    # It really does bound both. For one release it bounded only discovery,
    # while the key set never expired at all — so a key the issuer had
    # withdrawn went on being accepted until the process restarted, under a
    # setting whose name said otherwise. A setting that quietly stops
    # meaning what it says is worse than one that was never there.
    "GRANTOR_JWKS_CACHE_SECONDS": 3600,
    # A dotted path to a zero-argument callable returning an `httpx.Client`,
    # for a project that must reach the issuer through a proxy, present a
    # client certificate, or trust a private CA. One seam, used by every
    # request this package makes — the sign-in flow and the resource server
    # alike — so those cannot end up configured differently.
    "GRANTOR_HTTP_CLIENT_FACTORY": None,
    # A dotted path to a zero-argument callable returning the queryset of
    # people this project considers real — for a project whose users or
    # profiles are soft-deleted, or otherwise narrowed by a custom manager.
    #
    # Needed because `find_by_subject` filters across a relation, and a
    # related-field join reads the related table directly: the related
    # model's manager never runs, so rows it excludes are back in scope.
    # Without this a soft-deleted profile authenticates.
    "GRANTOR_USER_QUERYSET": None,
    # A dotted path to `handler(event)`, called for each verified security
    # event by `grantor_django.events.receive`.
    "GRANTOR_EVENT_HANDLER": None,
}


def get(name: str) -> Any:
    """One setting, with this library's default when the project has none."""
    if hasattr(settings, name):
        return getattr(settings, name)
    if name in _DEFAULTS:
        return _DEFAULTS[name]
    raise ImproperlyConfigured(f"{name} is not a grantor-django setting")


def issuer() -> str:
    return str(get("GRANTOR_ISSUER")).rstrip("/")


def client_id() -> str:
    return str(get("GRANTOR_CLIENT_ID"))


def client_secret() -> str | None:
    value = get("GRANTOR_CLIENT_SECRET")
    return str(value) if value else None


def callback_base_url() -> str:
    return str(get("GRANTOR_CALLBACK_BASE_URL")).rstrip("/")


def scope() -> str:
    value = get("GRANTOR_SCOPE")
    return value if isinstance(value, str) else " ".join(value)


def subject_field() -> tuple[str | None, str]:
    """``GRANTOR_SUBJECT_FIELD`` split into (related accessor, field name).

    ``"grantor_sub"`` → ``(None, "grantor_sub")`` — the field is on the user.
    ``"profile.grantor_sub"`` → ``("profile", "grantor_sub")``.
    """
    raw = str(get("GRANTOR_SUBJECT_FIELD"))
    if "." in raw:
        related, _, field = raw.rpartition(".")
        return related, field
    return None, raw


def http_client() -> Any:
    """The project's own ``httpx.Client``, or ``None`` for a fresh one each time."""
    path = get("GRANTOR_HTTP_CLIENT_FACTORY")
    if not path:
        return None
    from django.utils.module_loading import import_string

    return import_string(path)()


def cookie_samesite() -> str:
    return str(get("GRANTOR_COOKIE_SAMESITE"))


def cookie_secure() -> bool:
    value = get("GRANTOR_COOKIE_SECURE")
    if value is None:
        return not settings.DEBUG
    return bool(value)


def _session_login_is_mounted() -> bool:
    """Is ``grantor_django.urls`` actually included in this project?

    Asked of the URLconf rather than of a setting, because the URLconf is
    the fact — a project that includes the views needs a callback URL and a
    client id, and one that does not is a resource server or an admin and
    needs neither.
    """
    from django.urls import reverse

    try:
        reverse("grantor_django:callback")
    except Exception:
        # Deliberately broad. A system check runs while the project is still
        # coming up, and a URLconf that cannot be imported yet must produce
        # "the session views are not mounted", not a second error on top of
        # whatever is already wrong.
        return False
    return True


def _resource_server_is_configured() -> bool:
    rest = getattr(settings, "REST_FRAMEWORK", None) or {}
    classes = rest.get("DEFAULT_AUTHENTICATION_CLASSES") or ()
    return any("grantor_django.drf" in str(entry) for entry in classes)


def check_configuration() -> list[str]:
    """Every complaint this configuration deserves, as plain sentences.

    Returns messages rather than raising, so the system check can report all
    of them at once instead of one per restart.
    """
    problems: list[str] = []

    if not get("GRANTOR_ENABLED"):
        # Nothing is required of a configuration nobody is using yet. What
        # *is* set is still checked below, so a half-finished rollout still
        # hears about a malformed value before it is switched on.
        required: list[str] = []
    else:
        required = list(REQUIRED_SETTINGS)
        if _session_login_is_mounted():
            required.extend(SESSION_LOGIN_SETTINGS)
        if _resource_server_is_configured():
            required.append("GRANTOR_AUDIENCE")

    for name in required:
        value = getattr(settings, name, None)
        if not value or not isinstance(value, str):
            problems.append(f"{name} must be set to a non-empty string.")

    raw_issuer = getattr(settings, "GRANTOR_ISSUER", "")
    if isinstance(raw_issuer, str) and raw_issuer and not raw_issuer.startswith("https://"):
        # http:// would carry an authorization code and a client secret in
        # the clear. Localhost is not exempted here on purpose: an issuer is
        # a remote host by definition.
        problems.append("GRANTOR_ISSUER must be an https:// URL.")

    raw_callback = getattr(settings, "GRANTOR_CALLBACK_BASE_URL", "")
    if isinstance(raw_callback, str) and raw_callback and "://" not in raw_callback:
        problems.append(
            "GRANTOR_CALLBACK_BASE_URL must be an absolute URL — it is what the "
            "issuer redirects the browser back to, and it must match a redirect "
            "URI registered for this client exactly, trailing slash included."
        )

    method = getattr(settings, "GRANTOR_AUTH_METHOD", "client_secret_basic")
    if method not in ("client_secret_basic", "client_secret_post"):
        problems.append(
            "GRANTOR_AUTH_METHOD must be 'client_secret_basic' or 'client_secret_post'."
        )

    handler = get("GRANTOR_EVENT_HANDLER")
    if handler:
        from django.utils.module_loading import import_string

        try:
            function = import_string(handler)
            usable = callable(function) and not iscoroutinefunction(function)
        except (ImportError, TypeError, AttributeError):
            usable = False
        if not usable:
            problems.append(
                "GRANTOR_EVENT_HANDLER must be the dotted path of a function that is not async."
            )
        if get("GRANTOR_ENABLED") and not getattr(settings, "GRANTOR_CLIENT_ID", None):
            problems.append("GRANTOR_EVENT_HANDLER needs GRANTOR_CLIENT_ID: events name it.")

    return problems
