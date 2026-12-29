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
    EmbeddedCode,
    EmbeddedDenied,
    EmbeddedRedirectToWeb,
    EmbeddedStep,
    FactorCode,
    GrantorClient,
)

client = GrantorClient(ISSUER, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)

try:
    result = client.start_embedded(
        "sign-in",
        Credentials(email, password),
        end_user_address=address_of_the_person,
    )
except EmbeddedRedirectToWeb:
    ...  # only the hosted page can go on: start the ordinary sign-in
except EmbeddedDenied:
    ...  # say that it did not work, and nothing about why

if isinstance(result, EmbeddedStep) and result.name == "factor":
    session["grantor"] = result.attempt.dump()  # on the server, never in a cookie
    # ... ask for the code, then, in the next request:
    result = client.answer_embedded(
        result.attempt, FactorCode("totp", code), end_user_address=address_of_the_person
    )

if isinstance(result, EmbeddedCode):
    signed_in = client.finish_embedded(result)  # .tokens and the verified .claims
```

Four rules:

- **Send the person's own address**, from the connection or from a proxy you
  trust, never your server's. The issuer's limits count by it.
- **Keep the newest `attempt`.** Every answer replaces it, a refusal included
  (`exc.attempt`). `None` means the attempt is over.
- **Send anybody you cannot serve to the hosted page**: `EmbeddedRedirectToWeb`
  and any step you do not know.
- **Never log what a person typed.** The objects here do not print it; your
  own request logging might.

A sign-up has one more: when the last request gets no answer
(`EmbeddedUnavailable`), repeat exactly that request with `exc.attempt`, within
two minutes. The issuer answers for the same account and never makes a second.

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

The handler runs in a transaction and the event is accepted only once that has
committed. The same event can arrive twice, and events can arrive out of
order: keep `event.jti`, and order by `event.issued_at`. **An event informs and
never authorizes**: do not sign anybody in because one arrived. Without Django,
`GrantorClient.verify_security_event(body)` does the checking.

## Documentation

- [docs.grantor.id](https://docs.grantor.id) — quickstarts and guides
- [Security policy](SECURITY.md)

## Licence

MIT. © Allure Labs.
