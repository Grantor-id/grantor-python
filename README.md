# `grantor` · `grantor-django`

The official Python clients for [Grantor](https://grantor.id), an OAuth 2.1
/ OpenID Connect provider.

```sh
pip install grantor-django
```

> **Status: pre-release.** The packages are claimed and the API is still
> moving. Pin exactly until `1.0.0`.

## The rule

**The library may never require anything of the issuer that a stock OIDC
library could not do.** If a feature needs a change on the issuer side to
work, that change must be an RFC, or the feature is wrong. One optional
feature stands outside it and says so: [your own sign-in
screens](#your-own-sign-in-screens), which follow a draft.

Grantor promises every relying party that there is no proprietary SDK and
no bespoke endpoint — you can integrate with any conforming OIDC library,
configured from the issuer URL alone. These packages are sugar over that
standard flow, written because the same 800 lines had been hand-rolled
twice and had diverged exactly where the problem is hard. They are a
convenience, never a requirement, and there is a test on the server side
that keeps it that way.

## The two packages

| Package | What it is |
|---|---|
| **`grantor`** | The protocol core. Discovery, PKCE, code exchange, JWKS verification, userinfo, RP-initiated logout, error normalization. Sync and async. **No framework, no Django.** |
| **`grantor-django`** | The Django half — sign-in views, an authentication backend that links on `sub`, a DRF authentication class, and an admin with no local password. |

Install only what you use:

```sh
pip install grantor-django          # session sign-in
pip install grantor-django[drf]     # + resource server
pip install grantor-django[admin]   # + the Django admin behind Grantor
```

Writing an adapter for another framework? Depend on `grantor` alone. Every
pure step — building the authorization URL, verifying a token, parsing an
error — is public API, not a private helper, precisely so you can compose
them instead of copying them.

## One string is configured

```python
GRANTOR_ISSUER = "https://acme.api.grantor.id"
```

Everything else — authorization, token, JWKS and end-session endpoints —
is read from the issuer's discovery document. Do not transcribe endpoints
into your configuration; that is how a configuration goes stale while
still looking correct.

## Your own sign-in screens

**Use the hosted page.** It is the default for a reason: the password never
reaches your server, passkeys and Google work, consent and enrolling a second
factor are done for you, and new ways to sign in arrive without a release of
yours.

Embedded sign-in is for an application whose screens must be its own and that
accepts what comes with that: your server handles passwords. Do not use it

- from a page in a browser. The endpoint answers no cross-origin request, so
  the call always comes from your server or from a native application;
- for an application that belongs to somebody else than the organization the
  accounts belong to;
- to avoid a redirect. That alone is not worth holding passwords.

The issuer must enable it for your client, flow by flow. The endpoint follows
`draft-ietf-oauth-first-party-apps`, which is **a draft and not yet an RFC**,
and the step data and every parameter named `grantor_*` are Grantor's own. It
is the one thing here a stock OIDC library does not do, and nothing else
depends on it.

```python
from grantor import (
    Credentials,
    EmbeddedAttempt,
    EmbeddedCode,
    EmbeddedError,
    EmbeddedRedirectToWeb,
    FactorCode,
    GrantorClient,
)

client = GrantorClient(ISSUER, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)


def password_page(session, address, email, password):
    return go_on(
        session,
        lambda: client.start_embedded(
            "sign-in", Credentials(email, password), end_user_address=address
        ),
    )


def code_page(session, address, code):
    if not session.get("grantor"):
        return show("Start again.", start_again=True)
    attempt = EmbeddedAttempt.load(session["grantor"])
    return go_on(
        session,
        lambda: client.answer_embedded(attempt, FactorCode("totp", code), end_user_address=address),
    )


def go_on(session, ask):
    try:
        result = ask()
    except EmbeddedRedirectToWeb:
        return start_the_ordinary_sign_in()
    except EmbeddedError as exc:
        keep(session, exc.attempt)
        return show("That did not work.", start_again=exc.attempt is None)
    if isinstance(result, EmbeddedCode):
        signed_in = client.finish_embedded(result)
        return log_in(signed_in.claims["sub"])
    keep(session, result.attempt)
    if result.name == "factor" and "totp" in result.factors:
        return ask_for_the_code()
    return start_the_ordinary_sign_in()


def keep(session, attempt):  # on the server, never in a cookie
    session["grantor"] = attempt.dump() if attempt else None
```

Four rules:

- **Send the person's own address**, from the connection or from a proxy you
  trust, never your server's. The issuer's limits count by it.
- **Keep the newest `attempt`.** Every answer replaces it, a refusal included
  (`exc.attempt`). `None` means the person starts again.
- **Send anybody you cannot serve to the hosted page**: `EmbeddedRedirectToWeb`
  and any step you do not know.
- **Never log what a person typed.** The objects here do not print it; your
  own request logging might.

A sign-up needs a client with a secret, and has one more rule: when the last request gets no answer
(`EmbeddedUnavailable`), repeat exactly that request with `exc.attempt`, within
two minutes. The issuer answers for the same account and never makes a second.

A password recovery takes three answers, one for each step, and signs nobody
in:

| Step | Answer |
|---|---|
| `username` | `RecoveryAddress(email)` |
| `recovery-code` | `RecoveryCode(code)`, or `Resend()` |
| `new-password` | `RecoveryNewPassword(new_password)` |

To ask for the code and the password on one screen, answer `recovery-code`
with `RecoveryPassword(code, new_password)`. An issuer that has no
`recovery-code` step takes that same answer at `new-password`.

## Security events

The issuer can tell your server when an account is disabled, a password
changes or a phone is proved.

```python
# settings.py
GRANTOR_EVENT_HANDLER = "accounts.grantor.on_event"

# urls.py
from grantor_django.events import receive

urlpatterns += [path("grantor/events", receive)]


# accounts/grantor.py
def on_event(event):
    _, new = SeenEvent.objects.get_or_create(jti=event.jti)
    if new and event.type == "account-disabled":
        end_sessions_of(event.subject)
```

The handler runs in a transaction of the default database, and the event is
accepted only once that has committed. The issuer waits 5 seconds, so hand
anything slow to a task queue. The same event can arrive twice, and events can
arrive out of order: keep `event.jti` in a unique column, and order by
`event.issued_at`. **An event informs and
never authorizes**: do not sign anybody in because one arrived. Without Django,
`GrantorClient.verify_security_event(body)` does the checking.

## Documentation

- [docs.grantor.id](https://docs.grantor.id) — quickstarts and guides
- [Security policy](SECURITY.md)

## Licence

MIT. © Allure Labs.
