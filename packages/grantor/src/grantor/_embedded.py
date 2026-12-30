"""Sign-in on an application's own screens: the pure steps.

**Use the hosted page unless you have a reason not to.** Here your server
sees the password a person types. The issuer must have enabled the flow for
your client, and a page in a browser can never call this endpoint.

The endpoint is the one of ``draft-ietf-oauth-first-party-apps``, a draft and
not yet an RFC. Your server posts what the person typed; the issuer answers
an authorization code, or the next step. Parameters whose name starts with
``grantor_`` and most of the step data are Grantor's own.

**Everything a person typed travels in an object that does not print it.**
Answers, attempts and requests redact themselves, and a refusal is raised
from a frame that holds nothing else, because an error reporter captures
frame locals.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Any, ClassVar, Protocol

from ._discovery import DiscoveryDocument
from ._errors import GrantorError, ProtocolError, normalize_error
from ._pkce import CODE_CHALLENGE_METHOD, PkcePair, challenge_for, generate_nonce, generate_pkce
from ._requests import ClientAuth, TokenRequest

__all__ = [
    "FLOWS",
    "SIGN_IN",
    "SIGN_UP",
    "RECOVERY",
    "EMAIL_VERIFICATION",
    "PASSWORD_CHANGE",
    "PHONE_CHANGE",
    "EmbeddedAttempt",
    "EmbeddedAnswer",
    "Credentials",
    "FactorCode",
    "UseFactor",
    "SignUpDetails",
    "PhoneNumber",
    "PhoneCode",
    "SendPhoneCode",
    "EmailCode",
    "NewPassword",
    "RecoveryAddress",
    "RecoveryCode",
    "RecoveryNewPassword",
    "RecoveryPassword",
    "Resend",
    "Skip",
    "PasswordRule",
    "EmbeddedStep",
    "EmbeddedCode",
    "PasswordUpdated",
    "EmbeddedResult",
    "EmbeddedError",
    "EmbeddedInvalidRequest",
    "EmbeddedDenied",
    "EmbeddedSlowDown",
    "EmbeddedSessionEnded",
    "EmbeddedRedirectToWeb",
    "EmbeddedAccountExists",
    "EmbeddedUnavailable",
    "embedded_start_request",
    "embedded_answer_request",
    "read_embedded_response",
    "embedded_unreachable",
]

# --- the flows, as `grantor_flow` names them -----------------------------------

SIGN_IN = "sign-in"
SIGN_UP = "sign-up"
RECOVERY = "recovery"
#: The next three are a sign-in with one more step at the end.
EMAIL_VERIFICATION = "email-verification"
PASSWORD_CHANGE = "password-change"  # noqa: S105 - a flow's name
PHONE_CHANGE = "phone-change"

FLOWS = (SIGN_IN, SIGN_UP, RECOVERY, EMAIL_VERIFICATION, PASSWORD_CHANGE, PHONE_CHANGE)


# --- what must survive between two requests ------------------------------------


@dataclass(frozen=True)
class EmbeddedAttempt:
    """One attempt, as it stands after the last answer.

    Keep it **on your server**, tied to this person's session, and pass it
    back with their next answer. It is replaced at every answer: always keep
    the one in the newest result or exception.

    Nothing but ``flow`` is in the ``repr``. :meth:`dump` gives the plain
    values for a session store; they are secrets, so never put them in a
    cookie the browser can read or in a log.
    """

    flow: str
    code_verifier: str = field(repr=False)
    nonce: str = field(repr=False)
    auth_session: str = field(default="", repr=False)
    resource: str = field(default="", repr=False)
    #: The application's own name for a sign-up. Kept here so the final
    #: request can be repeated when its answer is lost.
    reference: str = field(default="", repr=False)

    def dump(self) -> dict[str, str]:
        """Plain strings, for a server-side session store."""
        return asdict(self)

    @classmethod
    def load(cls, values: Mapping[str, str] | None) -> EmbeddedAttempt:
        """What :meth:`dump` gave. :class:`GrantorError` when it is not that,
        an expired session's ``None`` included."""
        if isinstance(values, Mapping):
            known = {f.name: str(values[f.name]) for f in fields(cls) if f.name in values}
            if {"flow", "code_verifier", "nonce"} <= known.keys():
                return cls(**known)
            del known
        del values
        raise GrantorError("this is not a stored embedded attempt")


# --- what the person answered --------------------------------------------------


class EmbeddedAnswer:
    """What a person typed, or asked for, at one step.

    Every subclass prints its own name and nothing it holds.
    """

    #: The flows this answer can open an attempt with.
    opens: ClassVar[tuple[str, ...]] = ()

    def params(self) -> dict[str, str]:
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"


_SIGNED_IN = (SIGN_IN, EMAIL_VERIFICATION, PASSWORD_CHANGE, PHONE_CHANGE)


@dataclass(frozen=True, repr=False)
class Credentials(EmbeddedAnswer):
    """Answers ``password``: the email address and the password."""

    opens = _SIGNED_IN
    username: str
    password: str

    def params(self) -> dict[str, str]:
        return {"username": self.username, "password": self.password}


@dataclass(frozen=True, repr=False)
class FactorCode(EmbeddedAnswer):
    """Answers ``factor``. ``kind`` is one of the step's ``factors``."""

    kind: str
    code: str

    def params(self) -> dict[str, str]:
        return {"code_kind": self.kind, "code": self.code}


@dataclass(frozen=True, repr=False)
class UseFactor(EmbeddedAnswer):
    """Picks a factor. ``UseFactor("email")`` is what mails the first code."""

    kind: str

    def params(self) -> dict[str, str]:
        return {"action": f"use:{self.kind}"}


@dataclass(frozen=True, repr=False)
class SignUpDetails(EmbeddedAnswer):
    """Answers ``sign-up``: everything about the new account.

    ``email_attested`` has no default, on purpose. ``True`` is your
    application's word that it checked the address itself. It lets the person
    in and it is never shown as a verified email.

    ``reference`` is your own name for this sign-up. Choose a new one for
    each, and store it before you send this. Sent again with a correction, a
    sign-up keeps its reference.
    """

    opens = (SIGN_UP,)
    name: str
    email: str
    password: str
    phone_number: str
    reference: str
    email_attested: bool

    def params(self) -> dict[str, str]:
        return {
            "name": self.name,
            "username": self.email,
            "password": self.password,
            "phone_number": self.phone_number,
            "reference": self.reference,
            "email_attested": "true" if self.email_attested is True else "false",
        }


@dataclass(frozen=True, repr=False)
class PhoneNumber(EmbeddedAnswer):
    """Answers ``phone-number``, in international format (``+5511...``)."""

    number: str

    def params(self) -> dict[str, str]:
        return {"phone_number": self.number}


@dataclass(frozen=True, repr=False)
class PhoneCode(EmbeddedAnswer):
    """Answers ``phone-code`` and ``phone-verify``."""

    code: str

    def params(self) -> dict[str, str]:
        return {"code": self.code, "code_kind": "whatsapp"}


class SendPhoneCode(EmbeddedAnswer):
    """At ``phone-verify``: send the first code."""

    def params(self) -> dict[str, str]:
        return {"action": "use:whatsapp"}


@dataclass(frozen=True, repr=False)
class EmailCode(EmbeddedAnswer):
    """Answers ``email-code``."""

    code: str

    def params(self) -> dict[str, str]:
        return {"code": self.code}


@dataclass(frozen=True, repr=False)
class NewPassword(EmbeddedAnswer):
    """Answers ``password-change``: the password being replaced, asked for
    again, and the one that replaces it."""

    current: str
    new: str

    def params(self) -> dict[str, str]:
        return {"password": self.current, "new_password": self.new}


@dataclass(frozen=True, repr=False)
class RecoveryAddress(EmbeddedAnswer):
    """Answers ``username``: whose password is being recovered. Sent again
    at ``recovery-code`` or ``new-password``, it corrects the address, and a
    code already accepted no longer counts."""

    opens = (RECOVERY,)
    email: str

    def params(self) -> dict[str, str]:
        return {"username": self.email}


@dataclass(frozen=True, repr=False)
class RecoveryCode(EmbeddedAnswer):
    """Answers ``recovery-code``: the code alone, checked before the new
    password is asked for. The next step is ``new-password``.

    This is the code the issuer just sent, not the ``recovery-code`` kind of
    a second factor, which is :class:`FactorCode`."""

    code: str

    def params(self) -> dict[str, str]:
        return {"code": self.code}


@dataclass(frozen=True, repr=False)
class RecoveryNewPassword(EmbeddedAnswer):
    """Answers ``new-password``, once the code was accepted: the new password
    alone. After a refused one (``password_errors``), send another the same
    way, with no other code.

    :class:`EmbeddedDenied` here means that what the code earned has ended.
    Its ``step`` is ``recovery-code``: offer :class:`Resend`."""

    new_password: str

    def params(self) -> dict[str, str]:
        return {"new_password": self.new_password}


@dataclass(frozen=True, repr=False)
class RecoveryPassword(EmbeddedAnswer):
    """Answers ``recovery-code`` on one screen: the code and the new password,
    together. If only the password is refused, the step is ``new-password``
    and :class:`RecoveryNewPassword` goes on.

    It is also the only answer to an issuer that has no ``recovery-code`` step
    and goes from ``username`` straight to ``new-password``."""

    code: str
    new_password: str

    def params(self) -> dict[str, str]:
        return {"code": self.code, "new_password": self.new_password}


class Resend(EmbeddedAnswer):
    """Another code, at any step that sent one. Wait ``resend_after`` first."""

    def params(self) -> dict[str, str]:
        return {"action": "resend"}


class Skip(EmbeddedAnswer):
    """At ``phone-verify`` only: not now."""

    def params(self) -> dict[str, str]:
        return {"action": "skip"}


# --- what the issuer answered --------------------------------------------------


@dataclass(frozen=True)
class PasswordRule:
    """One rule a new password broke, by its code (``password_too_short``)
    and the numbers a sentence about it needs."""

    code: str
    params: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EmbeddedStep:
    """The issuer wants one more thing from the person.

    ``name`` is ``password``, ``factor``, ``sign-up``, ``phone-code``,
    ``email-code``, ``password-change``, ``username``, ``recovery-code``,
    ``new-password``, ``phone-number`` or ``phone-verify``. Send anybody you
    cannot serve to the hosted page: a newer issuer may name a step this list
    lacks.
    """

    name: str
    attempt: EmbeddedAttempt
    #: At ``factor``: ``totp``, ``recovery-code``, ``email``.
    factors: tuple[str, ...] = ()
    #: Seconds until another code may be asked for, and until this one dies.
    #: At ``new-password``, ``expires_in`` is the time left to choose one.
    resend_after: int | None = None
    expires_in: int | None = None
    #: At ``recovery-code``, for a confidential client: ``whatsapp`` or
    #: ``email``. **Never repeat it to the person**: it can say whether an
    #: address has an account. Out of the ``repr`` for the same reason.
    channel: str = field(default="", repr=False)
    #: At ``phone-verify``: the last two digits.
    phone_ending: str = field(default="", repr=False)


@dataclass(frozen=True)
class EmbeddedCode:
    """Signed in. Exchange it at once: ``finish_embedded(result)``."""

    code: str = field(repr=False)
    attempt: EmbeddedAttempt


@dataclass(frozen=True)
class PasswordUpdated:
    """A recovery is done. Nobody is signed in: ask for the new password."""


EmbeddedResult = EmbeddedStep | EmbeddedCode | PasswordUpdated


# --- refusals ------------------------------------------------------------------


class EmbeddedError(ProtocolError):
    """The issuer refused. ``str()`` is the bare code and nothing else.

    ``attempt`` is what to send the next answer with, or ``None`` when the
    person starts again. ``step`` is the step to show again, when the issuer
    named one; with an ``attempt`` and no ``step``, show the same one.

    An attempt can have ended without the issuer saying so. The next answer is
    then :class:`EmbeddedSessionEnded`.
    """

    def __init__(
        self,
        code: str,
        *,
        status: int | None = None,
        attempt: EmbeddedAttempt | None = None,
        step: EmbeddedStep | None = None,
        retry_after: int | None = None,
        password_errors: tuple[PasswordRule, ...] = (),
        description: str = "",
    ) -> None:
        super().__init__(code, status=status)
        self.attempt = attempt
        self.step = step
        #: Seconds, from ``Retry-After``.
        self.retry_after = retry_after
        self.password_errors = password_errors
        #: The issuer's sentence, written for a developer. Not for the person.
        self.description = description


class EmbeddedInvalidRequest(EmbeddedError):
    """``invalid_request``: something in the request cannot be used. After a
    refused password, ``password_errors`` says which rules it broke.

    Also raised with no request made (``status`` is ``None``) when the person
    left a field blank or typed something that is not text."""


class EmbeddedDenied(EmbeddedError):
    """``access_denied``: a wrong password, a wrong code, or somebody who may
    not enter. One answer for every cause: say only that it did not work."""


class EmbeddedSlowDown(EmbeddedError):
    """``slow_down``: too many tries. ``retry_after`` is ``None`` when the
    issuer does not say how long."""


class EmbeddedSessionEnded(EmbeddedError):
    """The attempt is dead: expired, already used, or out of tries."""


class EmbeddedRedirectToWeb(EmbeddedError):
    """Only the hosted page can go on: a passkey, enrolling a second factor,
    consent. Start an ordinary sign-in in the browser."""


class EmbeddedAccountExists(EmbeddedError):
    """The address already has an account. Said only once the phone was
    proved. Offer to sign in, or to recover the password."""


class EmbeddedUnavailable(EmbeddedError):
    """No usable answer: the network, a server error, or the same request
    still running.

    With a ``step``, the issuer could not send a code: go on from there.
    Without one, ``attempt`` is the one you sent, or ``None`` after a first
    request, which you start again. **For the last request of a sign-up,
    repeat exactly that request**, within two minutes: the issuer answers for
    the same account and never makes a second. Any other request may have
    arrived, and repeating it can answer :class:`EmbeddedSessionEnded`.
    """


_BY_CODE: dict[str, type[EmbeddedError]] = {
    "invalid_request": EmbeddedInvalidRequest,
    "access_denied": EmbeddedDenied,
    "slow_down": EmbeddedSlowDown,
    "invalid_session": EmbeddedSessionEnded,
    # A step with no `auth_session` to answer it with: out of tries.
    "insufficient_authorization": EmbeddedSessionEnded,
    "redirect_to_web": EmbeddedRedirectToWeb,
    "account_exists": EmbeddedAccountExists,
    "temporarily_unavailable": EmbeddedUnavailable,
}


#: Refusals the issuer can answer with the attempt untouched.
_MAY_GO_ON = (EmbeddedInvalidRequest, EmbeddedSlowDown, EmbeddedUnavailable)


# --- requests ------------------------------------------------------------------


def _end_user_address(auth: ClientAuth, value: str | None) -> dict[str, str]:
    """The person's own IP address, from a server that must not forget it.

    Without it the issuer would count every person against your server's one
    address. A client with no secret sends none: its requests come from the
    person's device.
    """
    if auth.client_secret is None:
        if value is not None:
            raise GrantorError("a client with no secret must not send end_user_address")
        return {}
    try:
        address = ipaddress.ip_address((value or "").strip())
    except ValueError:
        address = None
    if address is None or getattr(address, "scope_id", None):
        # Outside the handler, so that the text is not chained to this.
        raise GrantorError("end_user_address must be the person's own IP address")
    return {"end_user_address": str(address)}


def _request(url: str, auth: ClientAuth, data: Mapping[str, Any]) -> TokenRequest:
    """Nothing here may refuse: this frame holds what the person typed."""
    body = {name: value for name, value in data.items() if value not in (None, "")}
    basic = auth.apply(body)
    return TokenRequest(url=url, data=body, auth=basic)


def _unusable(answer: EmbeddedAnswer) -> str:
    """The first field that is blank or is not text, or nothing.

    A blank one would not be sent, and the issuer would read the request as
    another: a code left empty asks for a new code. A lone surrogate, which
    JSON can carry, cannot be encoded."""
    for name, value in answer.params().items():
        # A form field that never came, most often.
        if not isinstance(value, str):
            return f"{name} is missing"
        # A password may be made of anything, spaces included.
        if not (value if name.endswith("password") else value.strip()):
            return f"{name} is blank"
        try:
            value.encode()
        except UnicodeError:
            return f"{name} is not text"
    return ""


def _checked(answer: EmbeddedAnswer, attempt: EmbeddedAttempt) -> EmbeddedAttempt:
    if isinstance(answer, SignUpDetails) and answer.email_attested is not True:
        raise GrantorError("an embedded sign-up needs email_attested=True: check it first")
    problem = _unusable(answer)
    if problem:
        raise EmbeddedInvalidRequest("invalid_request", attempt=_live(attempt), description=problem)
    if not isinstance(answer, SignUpDetails):
        return attempt
    if attempt.reference not in ("", answer.reference):
        # The issuer may still hold the first one, and the final request is
        # recognised by it.
        raise GrantorError("a corrected sign-up keeps its reference")
    return replace(attempt, reference=answer.reference)


def _live(attempt: EmbeddedAttempt) -> EmbeddedAttempt | None:
    """The attempt, if there is anything to answer it with."""
    return attempt if attempt.auth_session else None


def embedded_start_request(
    discovery: DiscoveryDocument,
    *,
    auth: ClientAuth,
    end_user_address: str | None,
    flow: str = SIGN_IN,
    answer: EmbeddedAnswer | None = None,
    scope: str | Iterable[str] = "openid",
    resource: str | None = None,
    acr_values: str | None = None,
    max_age: int | None = None,
    pkce: PkcePair | None = None,
) -> tuple[EmbeddedAttempt, TokenRequest]:
    """The first request of an attempt, and the attempt it opens.

    ``answer`` may come with it when the person has already typed something:
    :class:`Credentials`, :class:`SignUpDetails` or :class:`RecoveryAddress`,
    by flow. With none, the first step is what comes back.
    """
    if flow not in FLOWS:
        raise GrantorError(f"flow must be one of {', '.join(FLOWS)}")
    if answer is not None and flow not in answer.opens:
        raise GrantorError(f"{type(answer).__name__} cannot start a {flow}")
    url = discovery.require("authorization_challenge_endpoint")
    pair = pkce or generate_pkce()
    attempt = EmbeddedAttempt(
        flow=flow, code_verifier=pair.verifier, nonce=generate_nonce(), resource=resource or ""
    )
    if answer is not None:
        attempt = _checked(answer, attempt)
    return attempt, _request(
        url,
        auth,
        {
            "response_type": "code",
            "grantor_flow": flow,
            "scope": scope if isinstance(scope, str) else " ".join(scope),
            "code_challenge": challenge_for(pair.verifier),
            "code_challenge_method": CODE_CHALLENGE_METHOD,
            "nonce": attempt.nonce,
            "resource": resource,
            "acr_values": acr_values,
            "max_age": None if max_age is None else str(max_age),
            **_end_user_address(auth, end_user_address),
            **(answer.params() if answer is not None else {}),
        },
    )


def embedded_answer_request(
    discovery: DiscoveryDocument,
    *,
    auth: ClientAuth,
    attempt: EmbeddedAttempt,
    answer: EmbeddedAnswer,
    end_user_address: str | None,
) -> tuple[EmbeddedAttempt, TokenRequest]:
    """Every later request, and the attempt it leaves behind."""
    if not attempt.auth_session:
        raise GrantorError("this attempt was never answered: start it first")
    url = discovery.require("authorization_challenge_endpoint")
    attempt = _checked(answer, attempt)
    return attempt, _request(
        url,
        auth,
        {
            "grantor_flow": attempt.flow,
            "auth_session": attempt.auth_session,
            # What makes the last request of a sign-up safe to repeat.
            "reference": attempt.reference,
            **_end_user_address(auth, end_user_address),
            **answer.params(),
        },
    )


# --- responses -----------------------------------------------------------------


class _Response(Protocol):
    status_code: int

    @property
    def headers(self) -> Mapping[str, str]: ...

    def json(self) -> Any: ...


def _seconds(value: Any) -> int | None:
    """Whole seconds, or ``None``: a date in ``Retry-After`` included."""
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return None


def _step(body: Mapping[str, Any], attempt: EmbeddedAttempt) -> EmbeddedStep | None:
    name = body.get("grantor_step")
    if not isinstance(name, str) or not name:
        return None
    factors = body.get("factors")
    return EmbeddedStep(
        name=name,
        attempt=attempt,
        factors=tuple(str(kind) for kind in factors) if isinstance(factors, list) else (),
        resend_after=_seconds(body.get("resend_after")),
        expires_in=_seconds(body.get("expires_in")),
        channel=str(body.get("channel") or ""),
        phone_ending=str(body.get("phone_ending") or ""),
    )


def _password_errors(body: Mapping[str, Any]) -> tuple[PasswordRule, ...]:
    rules = body.get("password_errors")
    if not isinstance(rules, list):
        return ()
    return tuple(
        PasswordRule(
            code=str(rule.get("code") or ""),
            params=dict(rule["params"]) if isinstance(rule.get("params"), Mapping) else {},
        )
        for rule in rules
        if isinstance(rule, Mapping)
    )


def read_embedded_response(
    response: _Response, attempt: EmbeddedAttempt
) -> EmbeddedResult | EmbeddedError:
    """Read an answer. The pure step.

    A refusal is **returned, not raised**: the body is a local here, and the
    traceback of an exception carries the locals of every frame it crossed.
    The caller raises it, from a frame that never held the body.
    """
    status = response.status_code
    try:
        body = response.json()
    except Exception:  # noqa: BLE001 - any decode failure means "not JSON"
        body = None
    if not isinstance(body, Mapping):
        # Something in front of the issuer answered. The request may have
        # arrived, so the attempt is kept.
        return EmbeddedUnavailable(f"http_{status}", status=status, attempt=_live(attempt))

    if status == 200:
        code = body.get("authorization_code")
        if isinstance(code, str) and code:
            return EmbeddedCode(code=code, attempt=attempt)
        if body.get("grantor_result") == "password-updated":
            return PasswordUpdated()
        return EmbeddedError("unexpected_response", status=status)

    renewed = body.get("auth_session")
    going_on = (
        replace(attempt, auth_session=renewed) if isinstance(renewed, str) and renewed else None
    )
    error = normalize_error(body, status=status)
    step = _step(body, going_on) if going_on is not None else None
    if error == "insufficient_authorization" and step is not None:
        return step

    kind = _BY_CODE.get(error, EmbeddedError)
    if status >= 500:
        # Whatever it says: this may be a gateway and not the issuer.
        kind = EmbeddedUnavailable
    if going_on is None and kind in _MAY_GO_ON and not body.get("grantor_step"):
        # Refused before the issuer looked at the attempt, most often: a
        # limit, or a request it could not read. What was sent still works.
        going_on = _live(attempt)
    return kind(
        error,
        status=status,
        attempt=going_on,
        step=step,
        retry_after=_seconds(response.headers.get("Retry-After")),
        password_errors=_password_errors(body),
        description=str(body.get("error_description") or ""),
    )


def embedded_unreachable(attempt: EmbeddedAttempt) -> EmbeddedUnavailable:
    """What to raise when no answer came at all."""
    return EmbeddedUnavailable("issuer_unreachable", attempt=_live(attempt))
