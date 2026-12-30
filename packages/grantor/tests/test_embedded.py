"""Sign-in on an application's own screens, against a scripted issuer.

The secrets below are distinctive, so that "it is not printed" cannot pass
by accident.
"""

from __future__ import annotations

import asyncio
import traceback
from urllib.parse import parse_qs

import grantor
import httpx
import pytest
from core_support import CLIENT_ID, ISSUER
from grantor import (
    Credentials,
    EmailCode,
    EmbeddedAttempt,
    EmbeddedCode,
    EmbeddedStep,
    FactorCode,
    NewPassword,
    PasswordUpdated,
    PhoneCode,
    PhoneNumber,
    RecoveryAddress,
    RecoveryCode,
    RecoveryNewPassword,
    RecoveryPassword,
    Resend,
    SendPhoneCode,
    SignUpDetails,
    Skip,
    UseFactor,
)

ADDRESS = "203.0.113.7"
CHALLENGE = f"{ISSUER}/oauth/authorize-challenge"
SECRET = "client-secret-7f3a9c"
PASSWORD = "typed-password-51c0"
NEW = "new-password-88d1"
CODE = "typed-code-904417"
FIRST, SECOND = "auth-session-one-a1", "auth-session-two-b2"
ANSWERED = "authorization-code-c3"
LOGIN = Credentials("ana@example.com", PASSWORD)
SIGN_UP = SignUpDetails(
    name="Ana Souza",
    email="ana@example.com",
    password=PASSWORD,
    phone_number="+5511987654321",
    reference="order-42",
    email_attested=True,
)
SECRETS = (SECRET, PASSWORD, NEW, CODE, FIRST, SECOND, ANSWERED, "+5511987654321")


class Issuer:
    """Answers what it is told to, and keeps every form it was posted."""

    def __init__(self, discovery_payload):
        self.discovery = {**discovery_payload, "authorization_challenge_endpoint": CHALLENGE}
        self.forms, self.headers, self.answers = [], [], []
        self.token = {"access_token": "at", "token_type": "Bearer"}

    def says(self, status, body, **headers):
        self.answers.append(httpx.Response(status, json=body, headers=headers))

    def asks(self, step, session=SECOND, **needs):
        self.says(
            403,
            {
                "error": "insufficient_authorization",
                "grantor_step": step,
                "auth_session": session,
                **needs,
            },
        )

    def __call__(self, request):
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json=self.discovery)
        # Blanks kept: an empty parameter is one the issuer would read.
        form = parse_qs(request.content.decode(), keep_blank_values=True)
        self.forms.append({name: value[0] for name, value in form.items()})
        self.headers.append(request.headers)
        if request.url.path == "/oauth/token":
            if isinstance(self.token, Exception):
                raise self.token
            if isinstance(self.token, httpx.Response):
                return self.token
            return httpx.Response(200, json=self.token)
        assert str(request.url) == CHALLENGE
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def issuer(discovery_payload):
    return Issuer(discovery_payload)


def client_for(issuer, secret=SECRET, **kwargs):
    http = httpx.Client(transport=httpx.MockTransport(issuer))
    return grantor.GrantorClient(
        ISSUER, http=http, client_id=CLIENT_ID, client_secret=secret, **kwargs
    )


@pytest.fixture
def client(issuer):
    return client_for(issuer)


def an_attempt(flow="sign-in", **values):
    return EmbeddedAttempt(
        flow=flow, code_verifier="v" * 43, nonce="n", auth_session=FIRST, **values
    )


def refused_with(issuer, client, status, body, answer=None, **headers):
    issuer.says(status, body, **headers)
    with pytest.raises(grantor.EmbeddedError) as refused:
        client.answer_embedded(
            an_attempt(), answer or FactorCode("totp", CODE), end_user_address=ADDRESS
        )
    return refused.value


class TestTheFirstRequest:
    def test_says_what_an_authorization_request_would(self, issuer, client):
        issuer.asks("factor", factors=["totp", "email"])
        step = client.start_embedded(
            "sign-in",
            LOGIN,
            end_user_address=ADDRESS,
            scope=["openid", "phone"],
            resource="https://api.example.com",
            acr_values="mfa",
            max_age=0,
        )
        form = issuer.forms[0]
        challenge = form.pop("code_challenge")
        assert challenge == grantor.challenge_for(step.attempt.code_verifier)
        assert form.pop("nonce") == step.attempt.nonce
        assert form == {
            "client_id": CLIENT_ID,
            "response_type": "code",
            "grantor_flow": "sign-in",
            "scope": "openid phone",
            "code_challenge_method": "S256",
            "resource": "https://api.example.com",
            "acr_values": "mfa",
            "max_age": "0",
            "end_user_address": ADDRESS,
            "username": "ana@example.com",
            "password": PASSWORD,
        }
        # As at the token endpoint, and never as a page would ask.
        assert issuer.headers[0]["authorization"].startswith("Basic ")
        assert "origin" not in issuer.headers[0]
        assert (step.name, step.factors) == ("factor", ("totp", "email"))
        assert step.attempt.auth_session == SECOND
        assert step.attempt.resource == "https://api.example.com"

    def test_may_carry_no_answer_yet(self, issuer, client):
        issuer.asks("password")
        assert client.start_embedded(end_user_address=ADDRESS).name == "password"
        assert "username" not in issuer.forms[0]

    @pytest.mark.parametrize("flow", grantor.FLOWS)
    def test_names_its_flow(self, issuer, client, flow):
        issuer.asks("password")
        step = client.start_embedded(flow, end_user_address=ADDRESS)
        assert issuer.forms[0]["grantor_flow"] == step.attempt.flow == flow

    @pytest.mark.parametrize(
        ("flow", "answer"),
        [("sign-up", LOGIN), ("sign-in", RecoveryAddress("a@b.co")), ("sign-in", PhoneCode("1"))],
    )
    def test_takes_only_an_answer_its_flow_begins_with(self, issuer, client, flow, answer):
        with pytest.raises(grantor.GrantorError):
            client.start_embedded(flow, answer, end_user_address=ADDRESS)
        assert issuer.forms == []

    def test_refuses_a_flow_it_does_not_know(self, client):
        with pytest.raises(grantor.GrantorError):
            client.start_embedded("signin", end_user_address=ADDRESS)

    def test_goes_only_to_the_issuers_own_origin(self, discovery_payload):
        elsewhere = "https://evil.example.com/oauth/authorize-challenge"
        with pytest.raises(grantor.DiscoveryError):
            grantor.parse_discovery_document(
                {**discovery_payload, "authorization_challenge_endpoint": elsewhere}, issuer=ISSUER
            )

    def test_an_issuer_without_the_endpoint_is_named(self, issuer, client):
        del issuer.discovery["authorization_challenge_endpoint"]
        with pytest.raises(grantor.DiscoveryError, match="authorization_challenge_endpoint"):
            client.start_embedded(end_user_address=ADDRESS)


class TestThePersonsAddress:
    def test_cannot_be_forgotten(self, client):
        with pytest.raises(TypeError):
            client.start_embedded("sign-in", LOGIN)
        with pytest.raises(TypeError):
            client.answer_embedded(an_attempt(), Resend())

    @pytest.mark.parametrize("value", [None, "", "unknown", "203.0.113.7, 10.0.0.1", "fe80::1%en0"])
    def test_must_be_one_address(self, issuer, client, value):
        for ask in (
            lambda: client.start_embedded("sign-in", LOGIN, end_user_address=value),
            lambda: client.answer_embedded(an_attempt(), Resend(), end_user_address=value),
        ):
            with pytest.raises(grantor.GrantorError):
                ask()
        assert issuer.forms == []

    def test_a_client_with_no_secret_sends_none(self, issuer):
        public = client_for(issuer, secret=None)
        with pytest.raises(grantor.GrantorError):
            public.start_embedded(end_user_address=ADDRESS)
        issuer.asks("password")
        public.start_embedded(end_user_address=None)
        assert "end_user_address" not in issuer.forms[0]
        assert issuer.forms[0]["client_id"] == CLIENT_ID
        assert "authorization" not in issuer.headers[0]


class TestALaterRequest:
    @pytest.mark.parametrize(
        ("answer", "sent"),
        [
            (LOGIN, {"username": "ana@example.com", "password": PASSWORD}),
            (FactorCode("totp", CODE), {"code_kind": "totp", "code": CODE}),
            (UseFactor("email"), {"action": "use:email"}),
            (PhoneNumber("+5511987654321"), {"phone_number": "+5511987654321"}),
            (PhoneCode(CODE), {"code": CODE, "code_kind": "whatsapp"}),
            (SendPhoneCode(), {"action": "use:whatsapp"}),
            (EmailCode(CODE), {"code": CODE}),
            (NewPassword(PASSWORD, NEW), {"password": PASSWORD, "new_password": NEW}),
            (RecoveryAddress("a@b.co"), {"username": "a@b.co"}),
            (RecoveryCode(CODE), {"code": CODE}),
            (RecoveryNewPassword(NEW), {"new_password": NEW}),
            (RecoveryPassword(CODE, NEW), {"code": CODE, "new_password": NEW}),
            (Resend(), {"action": "resend"}),
            (Skip(), {"action": "skip"}),
        ],
    )
    def test_sends_the_answer_and_nothing_of_the_first(self, issuer, client, answer, sent):
        issuer.asks("factor")
        client.answer_embedded(an_attempt(), answer, end_user_address=ADDRESS)
        assert issuer.forms[0] == {
            "client_id": CLIENT_ID,
            "grantor_flow": "sign-in",
            "auth_session": FIRST,
            "end_user_address": ADDRESS,
            **sent,
        }

    def test_what_the_step_needs_is_typed(self, issuer, client):
        issuer.asks("recovery-code", resend_after=60, expires_in=600, channel="whatsapp")
        step = client.answer_embedded(an_attempt(), Resend(), end_user_address=ADDRESS)
        assert (step.resend_after, step.expires_in, step.channel) == (60, 600, "whatsapp")
        issuer.asks("phone-verify", phone_ending="21")
        step = client.answer_embedded(an_attempt(), Resend(), end_user_address=ADDRESS)
        assert (step.phone_ending, step.resend_after) == ("21", None)

    def test_an_attempt_nobody_answered_cannot_go_on(self, client):
        fresh = EmbeddedAttempt(flow="sign-in", code_verifier="v", nonce="n")
        with pytest.raises(grantor.GrantorError):
            client.answer_embedded(fresh, Resend(), end_user_address=ADDRESS)

    def test_an_attempt_survives_a_session_store(self):
        attempt = an_attempt(resource="https://api.example.com", reference="order-42")
        assert EmbeddedAttempt.load(attempt.dump()) == attempt
        # One a later version stored, read after a rollback.
        assert EmbeddedAttempt.load({**attempt.dump(), "later": "x"}) == attempt


class TestSignUp:
    def test_says_that_the_application_vouches(self, issuer, client):
        issuer.asks("phone-code", resend_after=60, expires_in=600)
        step = client.start_embedded("sign-up", SIGN_UP, end_user_address=ADDRESS)
        form = issuer.forms[0]
        assert form["email_attested"] == "true"
        assert (form["name"], form["reference"]) == ("Ana Souza", "order-42")
        assert step.attempt.reference == "order-42"

    @pytest.mark.parametrize("word", [False, None, "false", 1])
    def test_and_must_mean_it(self, issuer, client, word):
        unchecked = SignUpDetails("Ana", "a@b.co", PASSWORD, "+5511987654321", "r", word)
        with pytest.raises(grantor.GrantorError):
            client.start_embedded("sign-up", unchecked, end_user_address=ADDRESS)
        with pytest.raises(grantor.GrantorError):
            client.answer_embedded(an_attempt("sign-up"), unchecked, end_user_address=ADDRESS)
        assert issuer.forms == []

    def test_a_correction_keeps_its_reference(self, issuer, client):
        issuer.asks("phone-code")
        held = an_attempt("sign-up", reference="order-42")
        client.answer_embedded(held, SIGN_UP, end_user_address=ADDRESS)
        assert issuer.forms[0]["reference"] == "order-42"
        with pytest.raises(grantor.GrantorError):
            client.answer_embedded(
                an_attempt("sign-up", reference="another"), SIGN_UP, end_user_address=ADDRESS
            )

    @pytest.mark.parametrize("lost", ["network", "running", "gateway", "gateway-json"])
    def test_a_lost_answer_is_asked_for_again_with_the_same_request(self, issuer, client, lost):
        """The issuer knows the repeat by its `auth_session` and `reference`."""
        if lost == "network":
            issuer.answers.append(httpx.ReadTimeout("no answer"))
        elif lost == "running":
            issuer.says(503, {"error": "temporarily_unavailable"}, **{"Retry-After": "2"})
        elif lost == "gateway":
            issuer.answers.append(httpx.Response(502, text="<html>"))
        else:
            issuer.says(502, {"error": "bad gateway"})
        attempt = an_attempt("sign-up", reference="order-42")
        with pytest.raises(grantor.EmbeddedUnavailable) as refused:
            client.answer_embedded(attempt, PhoneCode(CODE), end_user_address=ADDRESS)
        assert refused.value.attempt == attempt
        assert refused.value.retry_after == (2 if lost == "running" else None)

        issuer.says(200, {"authorization_code": ANSWERED})
        done = client.answer_embedded(
            refused.value.attempt, PhoneCode(CODE), end_user_address=ADDRESS
        )
        assert done.code == ANSWERED
        assert issuer.forms[0] == issuer.forms[1]
        assert issuer.forms[1]["reference"] == "order-42"

    def test_a_code_that_could_not_be_sent_goes_on_from_the_new_session(self, issuer, client):
        error = refused_with(
            issuer,
            client,
            503,
            {
                "error": "temporarily_unavailable",
                "grantor_step": "phone-code",
                "auth_session": SECOND,
            },
        )
        assert isinstance(error, grantor.EmbeddedUnavailable)
        assert (error.attempt.auth_session, error.step.name) == (SECOND, "phone-code")

    def test_out_of_tries_while_sending_is_not_offered_the_dead_session(self, issuer, client):
        body = {"error": "temporarily_unavailable", "grantor_step": "phone-code"}
        assert refused_with(issuer, client, 503, body).attempt is None


class TestRecovery:
    """The code is checked before the new password is asked for."""

    def test_step_by_step(self, issuer, client):
        def answer(attempt, given):
            return client.answer_embedded(attempt, given, end_user_address=ADDRESS)

        issuer.asks("recovery-code", session="s1", resend_after=60, expires_in=600)
        step = client.start_embedded(
            "recovery", RecoveryAddress("a@b.co"), end_user_address=ADDRESS
        )
        assert step.name == "recovery-code"

        refusal = {"error": "access_denied", "grantor_step": "recovery-code"}
        issuer.says(400, {**refusal, "auth_session": "s2"})
        with pytest.raises(grantor.EmbeddedDenied) as wrong:
            answer(step.attempt, RecoveryCode("000000"))
        assert wrong.value.step.name == "recovery-code"

        issuer.asks("new-password", session="s3", expires_in=900)
        step = answer(wrong.value.attempt, RecoveryCode(CODE))
        assert (step.name, step.expires_in, step.resend_after) == ("new-password", 900, None)

        weak = {"error": "invalid_request", "grantor_step": "new-password"}
        rules = [{"code": "password_too_short", "params": {"min_length": 12}}]
        issuer.says(400, {**weak, "auth_session": "s4", "password_errors": rules})
        with pytest.raises(grantor.EmbeddedInvalidRequest) as refused:
            answer(step.attempt, RecoveryNewPassword("short"))
        assert refused.value.step.name == "new-password"
        assert refused.value.password_errors[0].code == "password_too_short"

        issuer.says(200, {"grantor_result": "password-updated"})
        assert answer(refused.value.attempt, RecoveryNewPassword(NEW)) == PasswordUpdated()

        # Every answer goes with the newest session, and no code is repeated.
        sessions = [form.get("auth_session") for form in issuer.forms]
        assert sessions == [None, "s1", "s2", "s3", "s4"]
        assert [form.get("code") for form in issuer.forms] == [None, "000000", CODE, None, None]

    @pytest.mark.parametrize("answer", [RecoveryCode(CODE), RecoveryNewPassword(NEW)])
    def test_begins_with_the_address(self, issuer, client, answer):
        with pytest.raises(grantor.GrantorError):
            client.start_embedded("recovery", answer, end_user_address=ADDRESS)
        assert issuer.forms == []


class TestARefusal:
    @pytest.mark.parametrize(
        ("status", "code", "kind"),
        [
            (400, "access_denied", grantor.EmbeddedDenied),
            (400, "invalid_request", grantor.EmbeddedInvalidRequest),
            (429, "slow_down", grantor.EmbeddedSlowDown),
            (400, "invalid_session", grantor.EmbeddedSessionEnded),
            (403, "redirect_to_web", grantor.EmbeddedRedirectToWeb),
            (400, "account_exists", grantor.EmbeddedAccountExists),
            (401, "invalid_client", grantor.EmbeddedError),
            (400, "invalid_scope", grantor.EmbeddedError),
        ],
    )
    def test_has_a_type_of_its_own(self, issuer, client, status, code, kind):
        error = refused_with(issuer, client, status, {"error": code})
        assert type(error) is kind
        assert isinstance(error, grantor.ProtocolError)
        assert (error.code, error.status, error.step) == (code, status, None)
        # A limit, or a request nobody could read, is answered before the
        # issuer looks at the attempt: what was sent still works.
        untouched = code in ("invalid_request", "slow_down")
        assert error.attempt == (an_attempt() if untouched else None)

    def test_a_first_request_leaves_nothing_to_go_on_with(self, issuer, client):
        issuer.answers.append(httpx.ReadTimeout("no answer"))
        issuer.says(429, {"error": "slow_down"})
        issuer.answers.append(httpx.Response(502, text="<html>"))
        for _ in range(3):
            with pytest.raises(grantor.EmbeddedError) as refused:
                client.start_embedded("sign-in", LOGIN, end_user_address=ADDRESS)
            assert refused.value.attempt is None

    @pytest.mark.parametrize(
        "answer",
        [
            Credentials("ana@example.com", ""),
            Credentials(" ", PASSWORD),
            EmailCode("  "),
            EmailCode(None),
            Credentials("ana@example.com", None),
            RecoveryPassword("", NEW),
            RecoveryCode(" "),
            RecoveryNewPassword(""),
            FactorCode("totp", "12\ud800"),
        ],
    )
    def test_a_field_left_blank_is_said_without_asking_the_issuer(self, issuer, client, answer):
        with pytest.raises(grantor.EmbeddedInvalidRequest) as refused:
            client.answer_embedded(an_attempt(), answer, end_user_address=ADDRESS)
        assert issuer.forms == []
        assert (refused.value.attempt, refused.value.status) == (an_attempt(), None)
        assert refused.value.description

    def test_a_password_of_spaces_is_a_password(self, issuer, client):
        issuer.asks("factor")
        client.answer_embedded(an_attempt(), Credentials("a@b.co", "   "), end_user_address=ADDRESS)
        assert issuer.forms[0]["password"] == "   "

    def test_lets_the_person_try_again_with_the_new_session(self, issuer, client):
        error = refused_with(
            issuer,
            client,
            400,
            {
                "error": "access_denied",
                "error_description": "The sign-in was refused.",
                "grantor_step": "factor",
                "factors": ["totp"],
                "auth_session": SECOND,
            },
        )
        assert error.attempt == error.step.attempt
        assert error.attempt.auth_session == SECOND
        assert error.step.factors == ("totp",)
        assert error.description == "The sign-in was refused."

    def test_a_wait_is_whole_seconds_or_unknown(self, issuer, client):
        body = {"error": "slow_down"}
        assert refused_with(issuer, client, 429, body, **{"Retry-After": "90"}).retry_after == 90
        assert refused_with(issuer, client, 429, body).retry_after is None
        date = {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}
        assert refused_with(issuer, client, 429, body, **date).retry_after is None

    def test_a_refused_password_says_which_rules(self, issuer, client):
        rules = [
            {"code": "password_too_short", "params": {"min_length": 12}},
            {"code": "password_too_common"},
        ]
        error = refused_with(
            issuer,
            client,
            400,
            {
                "error": "invalid_request",
                "grantor_step": "password-change",
                "auth_session": SECOND,
                "password_errors": rules,
            },
        )
        assert [rule.code for rule in error.password_errors] == [
            "password_too_short",
            "password_too_common",
        ]
        assert error.password_errors[0].params == {"min_length": 12}

    def test_a_step_with_nothing_to_answer_it_with_is_the_end(self, issuer, client):
        body = {"error": "insufficient_authorization", "grantor_step": "password"}
        assert isinstance(refused_with(issuer, client, 403, body), grantor.EmbeddedSessionEnded)

    @pytest.mark.parametrize("body", [{}, {"authorization_code": ""}, {"grantor_result": "x"}])
    def test_a_success_that_says_nothing_is_not_one(self, issuer, client, body):
        error = refused_with(issuer, client, 200, body)
        assert (error.code, error.attempt) == ("unexpected_response", None)


class TestTheEnd:
    def test_a_recovery_signs_nobody_in(self, issuer, client):
        issuer.says(200, {"grantor_result": "password-updated"})
        done = client.answer_embedded(
            an_attempt("recovery"), RecoveryPassword(CODE, NEW), end_user_address=ADDRESS
        )
        assert done == PasswordUpdated()

    def test_a_code_is_exchanged_with_no_redirect_uri(self, issuer, client, jwks, mint):
        issuer.token["id_token"] = mint(nonce="n")
        done = EmbeddedCode(ANSWERED, an_attempt(resource="https://api.example.com"))
        signed_in = client.finish_embedded(done, jwks=jwks)
        assert issuer.forms[0] == {
            "client_id": CLIENT_ID,
            "grant_type": "authorization_code",
            "code": ANSWERED,
            "code_verifier": "v" * 43,
            "resource": "https://api.example.com",
        }
        assert signed_in.tokens.access_token == "at"
        assert signed_in.claims["nonce"] == "n"

    def test_the_configured_redirect_uri_stays_out_of_it(self, issuer):
        client = client_for(issuer, redirect_uri="https://app.example.com/cb")
        assert client.finish_embedded(EmbeddedCode(ANSWERED, an_attempt())).claims is None
        assert "redirect_uri" not in issuer.forms[0]

    def test_another_attempts_id_token_is_refused(self, issuer, client, jwks, mint):
        issuer.token["id_token"] = mint(nonce="somebody-elses")
        with pytest.raises(grantor.TokenError):
            client.finish_embedded(EmbeddedCode(ANSWERED, an_attempt()), jwks=jwks)


class TestNothingIsPrinted:
    @pytest.mark.parametrize(
        "held",
        [
            LOGIN,
            SIGN_UP,
            FactorCode("totp", CODE),
            PhoneNumber("+5511987654321"),
            PhoneCode(CODE),
            EmailCode(CODE),
            NewPassword(PASSWORD, NEW),
            RecoveryCode(CODE),
            RecoveryNewPassword(NEW),
            RecoveryPassword(CODE, NEW),
            an_attempt(),
            EmbeddedStep("factor", an_attempt()),
            EmbeddedCode(ANSWERED, an_attempt()),
        ],
        ids=lambda held: type(held).__name__,
    )
    def test_by_a_repr(self, held):
        shown = f"{held!r} {held}"
        assert not [value for value in SECRETS if value in shown]
        assert "v" * 43 not in shown

    def test_by_a_step_that_says_who_has_an_account(self):
        step = EmbeddedStep("recovery-code", an_attempt(), channel="email", phone_ending="21")
        assert "email" not in repr(step) and "21" not in repr(step)

    @pytest.mark.parametrize("how", ["refused", "unreachable", "address", "blank", "not-text"])
    def test_by_a_traceback_with_its_locals(self, issuer, client, how):
        answer = NewPassword(PASSWORD, {"blank": "", "not-text": NEW + "\ud800"}.get(how, NEW))
        if how == "refused":
            step = {"auth_session": SECOND, "grantor_step": "password-change"}
            issuer.says(400, {"error": "access_denied", **step})
        else:
            issuer.answers.append(httpx.ConnectError(f"boom {NEW}"))
        address = "not-an-address" if how == "address" else ADDRESS
        nothing_shown(
            lambda: client.answer_embedded(an_attempt(), answer, end_user_address=address)
        )

    def test_by_an_issuer_that_has_no_such_endpoint(self, issuer, client):
        del issuer.discovery["authorization_challenge_endpoint"]
        nothing_shown(lambda: client.start_embedded("sign-in", LOGIN, end_user_address=ADDRESS))
        nothing_shown(lambda: client.answer_embedded(an_attempt(), LOGIN, end_user_address=ADDRESS))

    @pytest.mark.parametrize("how", ["unreachable", "refused", "bad-token", "bad-expiry"])
    def test_by_an_exchange_that_fails(self, issuer, client, jwks, mint, how):
        done = EmbeddedCode(ANSWERED, an_attempt())
        issuer.token = {"access_token": "token-access-d4", "refresh_token": "token-refresh-e5"}
        if how == "unreachable":
            issuer.token = httpx.ConnectError("boom")
        elif how == "refused":
            issuer.token = httpx.Response(400, json={"error": "invalid_grant"})
        elif how == "bad-token":
            issuer.token["id_token"] = mint(nonce="somebody-elses")
        else:
            issuer.token["expires_in"] = "soon"
            assert client.finish_embedded(done, jwks=jwks).tokens.expires_in is None
            return
        extra = () if how != "bad-token" else (issuer.token["id_token"],)
        nothing_shown(lambda: client.finish_embedded(done, jwks=jwks), *extra)

    @pytest.mark.parametrize("stored", [None, {}, "text", {"auth_session": FIRST}])
    def test_by_a_stored_attempt_that_is_not_one(self, stored):
        nothing_shown(lambda: EmbeddedAttempt.load(stored))

    def test_by_a_call_that_is_given_up(self, issuer):
        """`wait_for` chains the cancellation, whose frames held the form."""

        async def never(request):
            if request.url.path.endswith("openid-configuration"):
                return httpx.Response(200, json=issuer.discovery)
            await asyncio.sleep(60)

        http = httpx.AsyncClient(transport=httpx.MockTransport(never))
        client = grantor.AsyncGrantorClient(
            ISSUER, http=http, client_id=CLIENT_ID, client_secret=SECRET
        )

        async def give_up():
            call = client.start_embedded("sign-in", LOGIN, end_user_address=ADDRESS)
            await asyncio.wait_for(call, 0.05)

        nothing_shown(lambda: asyncio.run(give_up()), kind=asyncio.TimeoutError, alone=False)

    def test_by_an_error_nobody_expected(self, issuer, client, mint):
        client.discovery()
        done = EmbeddedCode(ANSWERED, an_attempt())
        raw = issuer.token["id_token"] = mint(nonce="n")

        class Broken:
            def signing_key(self, raw, *, client=None):
                raise RuntimeError("no")

        nothing_shown(lambda: client.finish_embedded(done, jwks=Broken()), raw, kind=RuntimeError)
        client._http.close()
        nothing_shown(
            lambda: client.answer_embedded(an_attempt(), LOGIN, end_user_address=ADDRESS),
            kind=RuntimeError,
        )

    def test_by_any_other_exchange_of_the_library(self, issuer):
        client = client_for(issuer, redirect_uri="https://app.example.com/cb")
        issuer.token = httpx.ConnectError("boom")
        for code in (ANSWERED, ANSWERED + "\ud800"):
            with pytest.raises(grantor.ProtocolError) as failed:
                client.exchange_code(code, code_verifier="v" * 43)
            # The caller passed the code as text; the secret is ours to keep.
            assert failed.value.__cause__ is None and failed.value.__context__ is None
            assert ANSWERED not in str(failed.value)


def nothing_shown(call, *more, kind=grantor.GrantorError, alone=True):
    """What an error reporter captures: every frame of the library, and of
    anything the exception is chained to."""
    with pytest.raises(kind) as failed:
        call()
    exc = failed.value
    if alone:
        assert exc.__cause__ is None and exc.__context__ is None
    # The first two frames are this function and the test's own call, which
    # hold what was typed.
    trace = exc.__traceback__.tb_next.tb_next
    shown = "".join(
        traceback.TracebackException(type(exc), exc, trace, capture_locals=True).format()
    )
    held = (*SECRETS, "token-access-d4", "token-refresh-e5", "v" * 43, *more)
    assert not [value for value in held if value in shown], shown


def test_the_async_client_does_the_same(issuer, jwks, mint):
    issuer.asks("factor", session=FIRST, factors=["totp"])
    issuer.answers.append(httpx.ReadTimeout("no answer"))
    issuer.says(400, {"error": "access_denied", "auth_session": SECOND, "grantor_step": "factor"})
    issuer.says(200, {"authorization_code": ANSWERED})

    async def walk():
        client = grantor.AsyncGrantorClient(
            ISSUER,
            http=httpx.AsyncClient(transport=httpx.MockTransport(issuer)),
            client_id=CLIENT_ID,
            client_secret=SECRET,
        )
        step = await client.start_embedded("sign-in", LOGIN, end_user_address=ADDRESS)
        code = FactorCode("totp", CODE)
        with pytest.raises(grantor.EmbeddedUnavailable) as lost:
            await client.answer_embedded(step.attempt, code, end_user_address=ADDRESS)
        with pytest.raises(grantor.EmbeddedDenied) as wrong:
            await client.answer_embedded(lost.value.attempt, code, end_user_address=ADDRESS)
        done = await client.answer_embedded(wrong.value.attempt, code, end_user_address=ADDRESS)
        issuer.token["id_token"] = mint(nonce=done.attempt.nonce)
        return await client.finish_embedded(done, jwks=jwks)

    signed_in = asyncio.run(walk())
    assert signed_in.claims["sub"]
    assert [form.get("auth_session") for form in issuer.forms[:4]] == [None, FIRST, FIRST, SECOND]
