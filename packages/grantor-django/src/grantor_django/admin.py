"""A Django admin with no local password at all.

The third integration shape, and the one with the sharpest security
argument. The admin is a privileged surface on a public host, so it has no
local password path: ``ModelBackend`` need not be installed, admin users are
created with an unusable password, and the only way in is the authorization
code flow. There is nothing to brute-force and no credential to leak,
because none exists on this side.

Django's login form is **replaced**, not hidden. A hidden form is a form
somebody finds.

    from grantor_django.admin import GrantorAdminSite

    site = GrantorAdminSite(name="admin")

    GRANTOR_ADMIN_CLIENT_ID = env("GRANTOR_ADMIN_CLIENT_ID")
    GRANTOR_ADMIN_CLIENT_SECRET = env("GRANTOR_ADMIN_CLIENT_SECRET")
    GRANTOR_ADMIN_ROLE = "superadmin"

Privilege comes from a Grantor role and is **re-read on every sign-in,
including off**. Revoking the role at the issuer takes effect the next time
the person authenticates, rather than whenever somebody remembers to untick
a box in a database.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import asdict
from typing import Any

from django.conf import settings
from django.contrib.admin import AdminSite
from django.contrib.auth import get_user_model, load_backend
from django.contrib.auth import login as django_login
from django.contrib.auth import logout as django_logout
from django.core import signing
from django.core.exceptions import FieldDoesNotExist, ImproperlyConfigured, PermissionDenied
from django.http import HttpRequest, HttpResponse, HttpResponseNotAllowed, HttpResponseRedirect
from django.urls import path, reverse
from grantor import GrantorClient, GrantorError, ProtocolError, TokenError, parse_redirect_error

from . import backends, conf, transaction
from .views import relative_path_only

__all__ = ["GrantorAdminSite", "user_for_claims", "admin_client", "BREAK_GLASS_SETTING"]

logger = logging.getLogger("grantor_django.admin")

BREAK_GLASS_SETTING = "GRANTOR_ADMIN_BREAK_GLASS"

#: Which door this session came through into the admin. Only the admin's
#: own sign-in writes it, so a session opened anywhere else — the
#: application's sign-in, some other password login — is not an admin
#: session, whatever the user's flags say.
ADMIN_SESSION_KEY = "_grantor_admin_via"
VIA_GRANTOR = "grantor"
VIA_BREAK_GLASS = "break-glass"

# Its own cookie, so an admin sign-in and an application sign-in in the same
# browser cannot overwrite each other's transaction.
_TXN_COOKIE = "grantor_admin_txn"


def _required(name: str) -> str:
    value = getattr(settings, name, None)
    if not value or not isinstance(value, str):
        raise ImproperlyConfigured(
            f"{name} must be set to use the Grantor admin. The admin is a separate "
            "OAuth client from the application's: it asks for the `roles` scope and "
            "its own redirect URI, and sharing one client between the two would mean "
            "a token for the application is a token for the admin."
        )
    return value


def admin_client() -> GrantorClient:
    """The admin's own client — deliberately not the application's."""
    return GrantorClient(
        conf.issuer(),
        http=conf.http_client(),
        client_id=_required("GRANTOR_ADMIN_CLIENT_ID"),
        client_secret=_required("GRANTOR_ADMIN_CLIENT_SECRET"),
        # `roles` is the whole point: it is what says whether this person may
        # be here at all.
        scope="openid profile email roles",
        auth_method=conf.get("GRANTOR_AUTH_METHOD"),
        timeout=conf.get("GRANTOR_TIMEOUT"),
    )


def user_for_claims(claims: dict[str, Any]) -> Any:
    """Map a Grantor identity onto an admin user, or refuse.

    Both flags are set from the role on **every** sign-in, including to
    ``False``. A person whose role was revoked at the issuer loses the admin
    the next time they authenticate — and the record here says so, rather
    than keeping a stale ``is_superuser`` that some other surface might one
    day believe.
    """
    required_role = getattr(settings, "GRANTOR_ADMIN_ROLE", "superadmin")
    roles = claims.get("roles") or []
    holds_it = isinstance(roles, (list, tuple)) and required_role in roles

    User = get_user_model()
    username_field = getattr(User, "USERNAME_FIELD", "username")
    sub = str(claims["sub"])
    user = _find(claims, sub, username_field, link=holds_it)

    if user is not None and user.has_usable_password():
        # Every account this admin creates has no usable password — that is
        # what `[admin]` is. A row with one was made by some other path, and
        # granting it staff rights would hand the admin to whoever holds that
        # password. Leave it exactly as it is; an operator decides what it is.
        logger.warning(
            "grantor admin: refused sub %s — a local account with a usable password "
            "already holds that username",
            claims.get("sub"),
        )
        raise PermissionDenied("this account is managed outside the admin sign-in")

    if user is None:
        # A person being refused leaves no record behind. Creating one would
        # let anybody who can reach the issuer populate this table, and a row
        # in a table called `user` on an admin surface reads like an account
        # whether or not its flags say otherwise.
        if not holds_it:
            _refuse(claims, required_role)
        user = _new_admin_user(claims, sub, username_field)

    if _proved_email(claims) and not _email_is_identity(username_field):
        user.email = _proved_email(claims)
    user.is_active = True
    user.is_staff = holds_it
    user.is_superuser = holds_it
    user.save()

    if not holds_it:
        # An account that already exists is told the truth even as it is
        # turned away: never creating and never updating are different
        # rules, and only the first one is right.
        _refuse(claims, required_role)
    return user


def _subject_on_this_model() -> tuple[bool, bool]:
    """Whether ``GRANTOR_SUBJECT_FIELD`` names a real field, and whether it
    lives on the user model itself.

    The admin predates the setting being honoured here, and adopters whose
    username *is* the ``sub`` never had to set it, so its default may name a
    field their model does not have. That is not an error for them; it means
    the username lookup below is the only one that applies.
    """
    related, field = conf.subject_field()
    model = get_user_model()
    try:
        if related:
            model = model._meta.get_field(related).related_model
        model._meta.get_field(field)
    except FieldDoesNotExist:
        return False, False
    return True, related is None


def _find(claims: dict[str, Any], sub: str, username_field: str, *, link: bool) -> Any | None:
    """The same person the session sign-in would find, or ``None``.

    In the order :class:`~grantor_django.backends.GrantorBackend` uses, so
    the two doors cannot disagree about who somebody is (AUTH-326):

    1. the row ``GRANTOR_SUBJECT_FIELD`` links to this ``sub``;
    2. a row whose username is the ``sub``, which is how this admin has
       always created people, so every row it made before keeps working;
    3. the one-shot verified-email bootstrap, only when ``link`` is true.
       The caller passes whether the role is held: a person being turned
       away leaves no trace, and writing their ``sub`` onto a row is one.
    """
    resolvable, _ = _subject_on_this_model()
    if resolvable:
        user = backends.find_by_subject(sub)
        if user is not None:
            return user
    User = get_user_model()
    user = User._default_manager.filter(**{username_field: sub}).first()
    if user is not None:
        return user
    if resolvable and link:
        return backends.link_by_verified_email(claims, sub)
    return None


def _email_is_identity(username_field: str) -> bool:
    """Whether the email column says who somebody *is* here.

    Then it is never rewritten from a claim: the issuer's address for this
    person may differ in case or entirely, and the row it would collide with
    is somebody else's account.
    """
    if username_field == "email":
        return True
    try:
        return bool(get_user_model()._meta.get_field("email").unique)
    except FieldDoesNotExist:
        return False


def _proved_email(claims: dict[str, Any]) -> str:
    """The address, only when the issuer says it was proved (AUTH-595). The
    role decides who gets in; it proves nothing about the address, and an
    unproved one written as a username squats its real owner's account."""
    if claims.get("email_verified") is not True:
        return ""
    return claims.get("email") or ""


def _new_admin_user(claims: dict[str, Any], sub: str, username_field: str) -> Any:
    """A row for somebody with the role whom nothing here knows yet.

    Where the subject field lives on the user model, the row carries the
    ``sub`` there and its username follows the session sign-in's
    ``create_user``: the email, else the ``sub``. Behind a relation the
    related row is the project's to create, so the username stays the
    ``sub``, as it always was.

    A username somebody already holds is refused rather than inserted. It is
    a different person, or the same one whose link could not be proven, and
    neither is this sign-in's to decide.
    """
    User = get_user_model()
    resolvable, on_user = _subject_on_this_model()
    email = _proved_email(claims)
    username = (email or sub) if resolvable and on_user else sub
    if User._default_manager.filter(**{username_field: username}).exists():
        logger.warning(
            "grantor admin: refused sub %s — an account not linked to it already "
            "holds that username",
            sub,
        )
        raise PermissionDenied("an account not linked to this identity already exists")
    fields: dict[str, Any] = {username_field: username}
    if username_field != "email":
        fields["email"] = email
    user = User(**fields)
    if resolvable and on_user:
        _, field = conf.subject_field()
        setattr(user, field, sub)
    # No password path exists on this side, so there is nothing to guess.
    user.set_unusable_password()
    return user


def _session_backend(user: Any) -> str:
    """The installed backend the session will be read back through.

    Django stores this path in the session and, on every later request,
    loads the user through it, **but only if it is still listed in
    ``AUTHENTICATION_BACKENDS``**. Naming ``ModelBackend`` here, as this
    callback used to, made a project that followed this module's own advice
    and left ``ModelBackend`` out read every admin session back as
    anonymous: the admin sent the person to sign in, the issuer signed them
    straight back, and the browser gave up on "too many redirects"
    (AUTH-330).

    So: the first installed backend that can load this person again.
    """
    for dotted in settings.AUTHENTICATION_BACKENDS:
        try:
            backend = load_backend(dotted)
        except ImportError:
            continue
        if backend.get_user(user.pk) is not None:
            return dotted
    raise ImproperlyConfigured(
        "No backend in AUTHENTICATION_BACKENDS can load the admin's users back "
        "from the session. Install grantor_django.backends.GrantorBackend (or "
        "any backend whose get_user finds them); without one, every admin "
        "sign-in reads as anonymous on the next request."
    )


def _refuse(claims: dict[str, Any], required_role: str) -> None:
    logger.warning(
        "grantor admin: refused sub %s — the %s role is required",
        claims.get("sub"),
        required_role,
    )
    raise PermissionDenied(f"the {required_role} role is required to use this admin")


class GrantorAdminSite(AdminSite):
    """An admin whose login view is a redirect to the issuer."""

    def has_permission(self, request: HttpRequest) -> bool:
        """Staff flags *and* a session that came through this admin's door.

        `is_staff` is written by the admin sign-in from the role at that
        moment. A session opened by any other sign-in has not had the role
        re-read, so its flags may be stale; it is sent through the admin
        sign-in rather than let in on them. A break-glass session counts only
        while break-glass is on, so switching the setting off closes the
        sessions it opened, not only the form.
        """
        if not super().has_permission(request):
            return False
        via = request.session.get(ADMIN_SESSION_KEY)
        if via == VIA_GRANTOR:
            return True
        if via == VIA_BREAK_GLASS:
            return bool(getattr(settings, BREAK_GLASS_SETTING, False))
        return False

    def get_urls(self) -> list[Any]:
        return [
            path("grantor/callback", self.grantor_callback, name="grantor_callback"),
            *super().get_urls(),
        ]

    def _redirect_uri(self, request: HttpRequest) -> str:
        return request.build_absolute_uri(reverse(f"{self.name}:grantor_callback"))

    def login(self, request: HttpRequest, extra_context: Any = None) -> HttpResponse:
        """No password form. Straight to the issuer.

        Unless break-glass is on — see :meth:`_break_glass_login`, and read
        its docstring before turning it on.
        """
        if getattr(settings, BREAK_GLASS_SETTING, False):
            return self._break_glass_login(request, extra_context)

        # Same guard the session views use. Unvalidated, this sends the
        # browser off-site **after a successful sign-in** — the moment a
        # person is most likely to trust what they are looking at, on the
        # most privileged surface the product has. The library already had
        # `relative_path_only`; this path simply was not using it.
        next_url = relative_path_only(request.GET.get("next"), reverse(f"{self.name}:index"))
        try:
            authorization = admin_client().start_authorization(
                redirect_uri=self._redirect_uri(request)
            )
        except GrantorError as exc:
            raise PermissionDenied("the issuer is unreachable") from exc

        response = HttpResponseRedirect(authorization.url)
        _issue_txn(
            response,
            transaction.Transaction(
                state=authorization.state,
                code_verifier=authorization.code_verifier,
                nonce=authorization.nonce,
                next_url=next_url,
            ),
        )
        return response

    def _break_glass_login(self, request: HttpRequest, extra_context: Any = None) -> HttpResponse:
        """Django's password form, back, on purpose. **This is dangerous.**

        It exists because this product has an incident on record where
        enforcing a second factor locked out the only enrolled account, and
        an auth library that ships no way back is repeating it. It is still
        the thing an attacker most wants you to have left on.

        Turning it on requires two deliberate acts, not one: setting
        ``GRANTOR_ADMIN_BREAK_GLASS = True`` **and** giving somebody a usable
        password *and* ``is_staff``, which no normal path in this library
        ever does (``manage.py grantor_break_glass`` is the supported way,
        and it says the same things this docstring does).

        ``GRANTOR_ADMIN_BREAK_GLASS`` is a **Django setting, not an
        environment variable**. A project that keeps configuration in the
        environment has to read it across itself::

            GRANTOR_ADMIN_BREAK_GLASS = env.bool(
                "GRANTOR_ADMIN_BREAK_GLASS", default=False
            )

        Setting the variable alone changes nothing this library can see. A
        consumer set it, force-deployed, and the admin went on redirecting
        to the issuer — which reads as the break-glass being broken rather
        than as never having been switched on.

        And it needs ``ModelBackend`` in ``AUTHENTICATION_BACKENDS``. A
        project following this module's own advice does not install it, and
        then no password authenticates at all.

        Afterwards, in the audit trail at the issuer, check:

        * every admin sign-in during the window — break-glass sign-ins do
          **not** appear there, so anything that does was a normal sign-in
          and anything that happened without one was not;
        * the local ``last_login`` of the account you gave a password to;
        * that the password was removed **and ``is_staff`` revoked** and the
          setting turned back off — the step people forget, because by then
          it is working again. A close that leaves a staff row behind leaves
          a standing admin account on a surface whose whole argument is that
          none exists.

        Note what this path does **not** do: it does not consult the issuer
        at all, so the Grantor role check is bypassed rather than merely
        deferred. That is the point — the role check is what is broken when
        you need this — and it is the reason the window is closed rather
        than left open because it is working.
        """
        logger.error(
            "grantor admin: BREAK GLASS is enabled — the admin is accepting local "
            "passwords. Turn %s off once you are back in.",
            BREAK_GLASS_SETTING,
        )
        response = super().login(request, extra_context)
        if request.method == "POST" and request.user.is_authenticated:
            request.session[ADMIN_SESSION_KEY] = VIA_BREAK_GLASS
        return response

    def logout(self, request: HttpRequest, extra_context: Any = None) -> HttpResponse:
        """End the local session, then the issuer's.

        In that order. Somebody who signs out of an admin and is silently
        signed back in by a session they were never shown has been told
        something untrue — and on this surface, that is a privileged session
        they believe is closed.

        POST only, like :func:`grantor_django.views.sign_out` and like
        Django's own admin, whose templates sign out with a POST form on
        every supported version. A GET sign-out is a link any page can
        embed, and here it would end the issuer's session as well.
        """
        if request.method != "POST":
            return HttpResponseNotAllowed(["POST"])
        id_token = request.COOKIES.get(conf.get("GRANTOR_ID_TOKEN_COOKIE_NAME"), "")
        django_logout(request)

        destination = reverse(f"{self.name}:index")
        if id_token:
            try:
                destination = admin_client().end_session_url(
                    id_token,
                    post_logout_redirect_uri=conf.get("GRANTOR_POST_LOGOUT_REDIRECT_URI"),
                )
            except GrantorError:
                logger.warning(
                    "grantor admin: could not build the end-session URL; signed out locally"
                )

        response = HttpResponseRedirect(destination)
        response.delete_cookie(conf.get("GRANTOR_ID_TOKEN_COOKIE_NAME"), path="/")
        return response

    def grantor_callback(self, request: HttpRequest) -> HttpResponse:
        refusal = parse_redirect_error(request.GET)
        if refusal:
            # Surfaced rather than retried. A retry loop against a refusal is
            # how somebody ends up watching a redirect that never settles.
            raise PermissionDenied(f"the issuer refused the sign-in: {refusal}")

        try:
            txn = _read_txn(request)
        except transaction.InvalidTransaction as exc:
            raise PermissionDenied("this sign-in expired; start again") from exc

        if not secrets.compare_digest(request.GET.get("state", ""), txn.state):
            raise PermissionDenied("state mismatch")

        client = admin_client()
        try:
            tokens = client.exchange_code(
                request.GET.get("code", ""),
                redirect_uri=self._redirect_uri(request),
                code_verifier=txn.code_verifier,
            )
        except ProtocolError as exc:
            # Logged as well as raised. Django renders PermissionDenied as a
            # bare 403 page with no detail — correct for a browser, useless
            # for whoever has to work out why the admin stopped letting
            # people in. The code is safe to log and is the whole diagnosis.
            logger.warning("grantor admin: token exchange refused: %s", exc.code)
            raise PermissionDenied(
                f"the issuer refused the authorization code: {exc.code}"
            ) from exc
        except GrantorError as exc:
            raise PermissionDenied("the issuer is unreachable") from exc

        if not tokens.id_token:
            raise PermissionDenied("the issuer returned no ID token")
        try:
            claims = client.verify_id_token(tokens.id_token, nonce=txn.nonce)
        except TokenError as exc:
            logger.warning("grantor admin: id token rejected: %s", exc.reason)
            raise PermissionDenied(f"the ID token was rejected: {exc.reason}") from exc

        user = user_for_claims(claims)
        django_login(request, user, backend=_session_backend(user))
        request.session[ADMIN_SESSION_KEY] = VIA_GRANTOR

        response = HttpResponseRedirect(txn.next_url or reverse(f"{self.name}:index"))
        _clear_txn(response)
        response.set_cookie(
            conf.get("GRANTOR_ID_TOKEN_COOKIE_NAME"),
            tokens.id_token,
            httponly=True,
            secure=conf.cookie_secure(),
            samesite=conf.cookie_samesite(),
            path="/",
        )
        return response


def _issue_txn(response: HttpResponse, txn: transaction.Transaction) -> None:
    response.set_cookie(
        _TXN_COOKIE,
        signing.dumps(asdict(txn), salt=transaction.SALT),
        max_age=conf.get("GRANTOR_TXN_MAX_AGE"),
        httponly=True,
        secure=conf.cookie_secure(),
        samesite=conf.cookie_samesite(),
        path="/",
    )


def _read_txn(request: HttpRequest) -> transaction.Transaction:
    raw = request.COOKIES.get(_TXN_COOKIE, "")
    if not raw:
        raise transaction.InvalidTransaction("no transaction cookie")
    try:
        payload = signing.loads(raw, salt=transaction.SALT, max_age=conf.get("GRANTOR_TXN_MAX_AGE"))
    except signing.BadSignature as exc:
        raise transaction.InvalidTransaction("bad or expired transaction") from exc
    return transaction.Transaction(**payload)


def _clear_txn(response: HttpResponse) -> None:
    response.delete_cookie(_TXN_COOKIE, path="/")
