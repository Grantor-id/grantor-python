# Changelog

Written before the tag, never after. A changelog assembled from commits
after a release is a list of commits.

Both packages move in lockstep through `0.x` and share one entry per
release; they decouple at `1.0.0`.

## 0.3.1 · 2026-12-30

### Added

- **Password recovery with the code checked first.** An issuer that has the
  `recovery-code` step asks for the code there, and for the new password only
  once the code is accepted (AUTH-658). Which answer to send, by step:
  - at `recovery-code`, `RecoveryCode(code)`: the code alone. The next step is
    `new-password`;
  - at `new-password`, `RecoveryNewPassword(new_password)`: the new password
    alone. A refused one can be followed by another, with no other code;
  - at `recovery-code`, `RecoveryPassword(code, new_password)` still sends
    both together, for an application that asks for them on one screen.

  An issuer without that step goes from `username` straight to `new-password`
  and takes only `RecoveryPassword` there, as with 0.3.0. **A screen chosen by
  the step's name needs one for `recovery-code`** before the issuer gains it.

### Changed

- `grantor-django` requires `grantor>=0.3.1`. The adapter itself is unchanged;
  it moves in lockstep.

## 0.3.0 · 2026-12-29

Needs an issuer that serves `authorization_challenge_endpoint` for the first
entry, and one that sends security events for the second. Everything else
works as before against any issuer.

### Added

- **Sign-in on your application's own screens.** `start_embedded`,
  `answer_embedded` and `finish_embedded`, on both clients, drive
  `POST /oauth/authorize-challenge`
  (`draft-ietf-oauth-first-party-apps`): sign-in, sign-up, password
  recovery, proving an address, changing a password and changing a phone.
  Steps, answers and refusals are typed, and PKCE and the ID token's nonce
  are handled. **The hosted page is still the default**; the README says
  when each is right. `end_user_address`, the address of the person's own
  device, has no default, so a server cannot forget it (AUTH-644).
- **Security events.** `verify_security_event` checks the type, signature,
  issuer, audience and `jti` of an event the issuer posted, and
  `grantor_django.events.receive` is the view that takes it and calls
  `GRANTOR_EVENT_HANDLER` (AUTH-644).
- `exchange_code_request` accepts `redirect_uri=None`, for the code of an
  embedded flow, which has none.

### Changed

- `authorization_challenge_endpoint`, when the discovery document has one,
  must share the issuer's origin, like the other endpoints a server calls.
- **An unreachable issuer no longer chains the HTTP library's exception.**
  `ProtocolError("issuer unreachable: ConnectError")` still names it, but
  `__cause__` is now `None`: the frames of the original hold the form that
  was being sent, client secret included, and an error reporter
  that captures locals would have kept them. The same holds for a call that is
  cancelled.
- A token response whose `expires_in` is not a number answers
  `expires_in=None` instead of raising `ValueError`.
- `grantor-django` requires `grantor>=0.3.0`.

## 0.2.0 · 2026-12-21

**Breaking: provisioning now requires `email_verified` to be `true`.** A
project with `GRANTOR_CREATE_UNKNOWN_USERS` on no longer creates an account
for an address the token does not say was proved. A sign-in without it ends
at `grantor_error=account_not_found`. The minor version moves because of
this; read the first entry below before upgrading.

### Changed (breaking)

- **`GRANTOR_CREATE_UNKNOWN_USERS` provisions only a proved address.** A
  person this project has never seen, presenting an `email`, gets an
  account only when the token says `email_verified` is `True` (the
  boolean, not a truthy string), the same rule the verified-email
  bootstrap already applied. A token with no `email` at all (an access
  token without the email scope, through the DRF resolver) still
  provisions an account named by its `sub`, with no address.
  Before, the account was created with whatever `email` the token
  carried, and everything that later trusts an account's email (the
  bootstrap, the project's own lookups) trusted an address nobody showed
  they hold. A sign-in without it now ends at
  `grantor_error=account_not_found`, as for provisioning turned off. A
  project that provisioned people whose address was never proved must
  ask the issuer to verify it first (AUTH-595, logic-races#11). The same
  sign-in path serves the DRF resolver, so the rule holds there too.
- **The admin writes only a proved address.** `grantor-django[admin]`
  names a new admin account by its email only when that address is
  proved, and otherwise by its `sub`; an existing admin's `email` is
  updated from the token only when proved. The role decides who gets in;
  it proves nothing about the address, and an unproved one written as a
  username would squat the account its real owner gets later.

### Fixed

- **Discovery and the key fetch followed redirects.** Every call this
  library makes now refuses a redirect per request, whatever client it
  goes through: discovery, the JWKS, and the token, userinfo and
  revocation calls, including through a client the project supplied
  (`http=`, `GRANTOR_HTTP_CLIENT_FACTORY`) that follows redirects for
  everything else. A redirect is an answer that is not 200. Before, only
  the clients the library built itself refused, and a supplied client
  could carry a refresh's client secret to another host on a 307. A redirect could move the key fetch, and with it which
  keys this library trusts, to another host (AUTH-595, infra-ssrf#10).
- **The endpoints a server calls were taken from the document wherever
  they pointed.** `token_endpoint`, `jwks_uri`, `userinfo_endpoint` and
  `revocation_endpoint` must now share the configured issuer's origin
  (scheme, host and port), or discovery raises `DiscoveryError` naming
  the endpoint. The token exchange carries the client secret; it now goes
  only to the issuer it was configured for. The browser-facing
  endpoints are not bound (AUTH-595, infra-ssrf#10).
- `grantor-django` requires `grantor>=0.2.0`.

## 0.1.7 · 2026-10-06

### Changed

- `grantor-django` requires `grantor>=0.1.7`. The core itself is unchanged;
  it moves in lockstep.

### Fixed

- **The admin logged people in under `ModelBackend`, installed or not.**
  Django reads a session back only through a backend still listed in
  `AUTHENTICATION_BACKENDS`, and this module's own advice is to leave
  `ModelBackend` out. A project that followed it signed in at the issuer,
  came back to an admin that read the session as anonymous, was sent to
  sign in again, and ended on "too many redirects". The callback now logs
  the person in under the first installed backend that can load them
  again, and raises `ImproperlyConfigured` with the reason when none can
  (AUTH-330).

## 0.1.6 · 2026-10-05

### Changed

- `grantor-django` requires `grantor>=0.1.6`. The core itself is unchanged;
  it moves in lockstep.

### Fixed

- **The admin found people by username instead of by their subject.**
  `GrantorAdminSite` looked a person up with `USERNAME_FIELD == sub`, while
  the session sign-in uses `GRANTOR_SUBJECT_FIELD` and the verified-email
  bootstrap. A project whose username is anything other than the `sub`
  found nobody, so the admin built a second row for a person who already
  had one; where the username is a unique email, that insert failed and
  every admin sign-in answered 500. The admin now resolves people the way
  `GrantorBackend` does: the subject field first, then a username equal
  to the `sub` (so every row the admin made before keeps working), then
  the one-shot verified-email link, for a holder of the role only
  (AUTH-326).
- **A new admin row never takes a username somebody already holds.** It is
  refused with a 403 and a log line rather than inserted.
- **The admin no longer rewrites an email that is the username** (or is
  unique) from the issuer's claim. Elsewhere it still keeps the email in
  step with the issuer.
- A person new to the admin gets the `sub` in the subject field when that
  field lives on the user model, and the username the session sign-in's
  `create_user` would give them (the email, else the `sub`). Where the
  subject lives behind a relation, the username stays the `sub`, as
  before.

## 0.1.5 · 2026-09-28

### Changed

- `grantor-django` requires `grantor>=0.1.5`: the access-token and repr
  changes below live in the core.

- **Access-token verification requires the claims an access token
  carries.** `ACCESS_TOKEN_REQUIRED_CLAIMS` now includes `client_id` and
  `scope`, which the issuer puts in every access token.
  `verify_access_token`, `async_verify_access_token` and the clients'
  `verify_access_token` refuse a token without them with a `TokenError`
  ("token lacks a required claim"). This applies whatever `audience` is
  given; an access token audienced to the client itself (no resource
  server) still verifies. If you mint tokens yourself in tests, give them
  `client_id` and `scope` as the issuer does.
- **Reprs no longer include secret values.** `ClientAuth` omits the client
  secret. `TokenRequest` shows its URL, the names of its form fields and
  whether basic auth is set, but not the field values, the basic-auth pair
  or the headers. `AuthorizationRequest`, `PkcePair` and the Django
  adapter's `Transaction` omit the PKCE verifier. Attribute access is
  unchanged.
- **Admin sign-out requires POST.** `GrantorAdminSite.logout` answers a GET
  with `405 Method Not Allowed`, matching the library's session sign-out
  and Django's own admin, whose templates already sign out with a POST
  form on 4.2 and 5.x. A custom template or link that signs out of the
  admin with a GET needs to become a POST form with `{% csrf_token %}`.

## 0.1.4 · 2026-09-26

### Changed

- `grantor-django` requires `grantor>=0.1.4`. The core itself is unchanged;
  it moves in lockstep.

### Added

- **A boot warning when the sign-in views have no backend to answer them
  (`W003`).** Adding the app does not install `GrantorBackend`: Django keeps
  whatever `AUTHENTICATION_BACKENDS` says, and its default, `ModelBackend`
  alone, cannot answer Grantor's claims. Every sign-in was then refused as
  `account_not_found`, which names the wrong cause and sends the reader to
  their database instead of their settings. `manage.py check` now says so
  when the session views are mounted, `GRANTOR_ENABLED` is on and no
  backend ending in `GrantorBackend` is listed. It stays quiet for a
  resource-server-only or admin-only install. The published quickstart
  shows the setting (AUTH-233).

### Fixed

- **A `NULL` subject column made the email bootstrap match nobody.** The
  bootstrap looked for an unlinked account with `<field> = ''`, and in SQL
  that never matches `NULL`. On a project whose subject column is
  `null=True`, which is the natural pairing with `unique=True` because
  NULLs never collide, a real person's **first** sign-in was refused with
  `account_not_found`. It worked the moment a `sub` existed, so any test
  that seeded one stayed green. Found by the third consumer before it wrote
  a line against the issuer (AUTH-232).

  `""` and `NULL` now both mean "not linked yet", on both lookup routes.
  Across a relation, "not linked" also requires the row to exist: a LEFT
  JOIN makes `<row>__<field> IS NULL` true for a user with no row at all,
  and there is nowhere to write their `sub`.

  **Nothing to change if your column is `blank=True, default=""`.** If you
  worked around this by reshaping a nullable column into that form, the
  workaround keeps working and is no longer needed.

## 0.1.3 — 2026-09-23

### Changed

- `grantor-django` requires `grantor>=0.1.3`.

- **The admin sign-in manages only the accounts it creates.** Those never
  have a usable password. An existing account that does have one is left
  untouched, and signing in to the admin as it is refused with a 403 and a
  log line. It is an account some other part of the project manages, and
  an operator should decide what it is.

- **Only the admin's own sign-in opens the admin.** Staff flags alone no
  longer admit a session:
  - A session opened by any other sign-in in the project is sent through
    the admin sign-in, which re-reads the role from the issuer.
  - A break-glass session counts only while `GRANTOR_ADMIN_BREAK_GLASS` is
    on, so switching it off closes the sessions it opened, not just the
    form.

- **Unknown signing keys no longer each cost a trip to the issuer.** A
  token naming a `kid` the cached set lacks still triggers an immediate
  refetch, so a key rotation is picked up at once. Further unknown-`kid`
  refetches on a fresh set are then limited to one per 30 seconds
  (`JwksCache(refetch_interval=...)`), and concurrent misses share one
  fetch. Expiry of the cached set is unchanged.

## 0.1.2 — 2026-09-22

### Added

- **A resource server can name the tenant and the applications it
  accepts.** An issuer is an *organization*, and an organization may run
  several tenants and many applications; `aud` says a token is for this
  API, and these say it came from where this API expects. Both are
  optional and both are recommended:

      GRANTOR_TENANT = "northwind"                 # the tenant's slug
      GRANTOR_ALLOWED_CLIENT_IDS = ["web-app-id"]  # who may call this API

  Outside Django, `verify_access_token` and `async_verify_access_token`
  take the same two as `tenant=` and `client_ids=`, and
  `check_access_token_origin` applies them to claims already verified. A
  token that names no tenant does not match a pinned one.

### Changed

- `grantor-django` requires `grantor>=0.1.2`.

## 0.1.1 — 2026-09-21

### Added

- **A check for the one thing the safe default cannot enforce
  (`W002`).** `0.1.0` resolves `sub` through the subject model's
  **default** manager, and Django takes whichever manager is declared
  first. A project that declares its unfiltered escape hatch first —

      all_objects = models.Manager()      # declared first: the default
      objects = SoftDeleteManager()

  — gets lookups that read every row, which is the `0.1.0a0` behaviour
  with no setting to blame and nothing in the code to notice. Whoever
  writes the base model is making a security decision without being told
  it is one. The check fires only on that shape: the default manager is
  plain and some other manager on the model is not.

  Found by the second consumer reading `0.1.0`'s fix rather than trusting
  it, which is the same way the fix it completes was found.

## 0.1.0 — 2026-09-22

### Fixed

- **The soft-delete fix from `0.1.0a0` was opt-in, so by default it fixed
  nothing.** `GRANTOR_USER_QUERYSET` defaulted to
  `User._default_manager.all()` — exactly what the join already read. A
  project that installed the release, read "fixed", and configured nothing
  was still exposed, with a green suite, because no test ran without the
  setting. Found by probing the published wheel rather than reading this
  file.

  **The safe route is now the default.** When `GRANTOR_SUBJECT_FIELD` names
  a related field, lookups go through **that model's own default manager**,
  which is what every hand-rolled implementation did before this library
  existed. A project with soft-deleted rows is correct without configuring
  anything. `GRANTOR_USER_QUERYSET` still overrides, for a project whose
  answer is something else — and a new system check (`W001`) says so at
  boot when it does, because overriding is now the one way left to
  reintroduce the defect.

  The email bootstrap took the same route and had the same hole: a deleted
  profile has no `sub`, so it read as unlinked and was claimable by anybody
  who could prove the address.

  **On urgency, measured rather than assumed:** the only consumer with a
  soft-deleting `Profile` had **zero** soft-deleted rows carrying a `sub`.
  Nobody was ever exposed. The severity was real; the urgency was lower,
  and the fix is for the next project rather than the last one.

  **How to tell whether your project is covered.** *Added 2026-09-26, after
  the release (AUTH-225).* This entry said "fixed" and did not say how to
  check, which is the same omission that made the `0.1.0a0` fix look
  finished. The check is the one that found the defect:

  1. Have a test that removes a person the way your project does (soft
     delete, `is_active=False`), keeps their `sub` on the row, and asserts
     that signing in with that `sub` is refused. If there is none, write it
     first; everything below depends on it.
  2. Remove `GRANTOR_USER_QUERYSET` from your settings, if you set it, and
     run that test on `>=0.1.1`. It should pass, because the safe route is
     now the default. If it fails, the manager that filters those rows is
     not your model's default manager, and `manage.py check` names the
     shape as `grantor_django.W002`.
  3. Pin `grantor-django==0.1.0a0` (with `grantor==0.1.0a0`) and run the
     same test, still without the setting. It should **fail**. A test that
     passes on both versions is not testing this.

## 0.1.0a0 — 2026-09-21

First release. Claims the names and proves the release path.

### Fixed — what two real consumers found

Every one of these was invisible from inside the library and obvious from
inside a project using it.

- **A soft-deleted account could sign in.** `find_by_subject` filters across
  a relation, and a related-field join reads the related table directly —
  the related model's manager never runs. A `Profile` manager excluding
  soft-deleted rows was bypassed, so a deleted profile authenticated, and
  with a conditional unique index on live rows the same `sub` could be
  linked to a second live account while the deleted one went on signing in.
  Two accounts, one subject. `GRANTOR_USER_QUERYSET` names the queryset a
  project considers real.
- **A withdrawn signing key never stopped being accepted.** The JWKS cache
  had no expiry at all: rotation *in* was handled, rotation *out* was not,
  so revoking a compromised key meant restarting every consumer. Worse,
  `GRANTOR_JWKS_CACHE_SECONDS` had survived into bounding only the
  discovery document — a setting quietly no longer meaning what its name
  said. It now bounds the key set, which is what it always claimed.
- **An open redirect on the admin sign-in.** `?next=` went unvalidated into
  the transaction and was followed *after* a successful sign-in — the
  moment somebody is most likely to trust what they see, on the most
  privileged surface there is. The session views' own guard now covers it.
- **`/sso/logout` ignored `GRANTOR_ENABLED`.** A dark deploy published a
  live sign-out that reached the real issuer. All three routes answer 404
  now, and the test asserts the issuer is never contacted rather than that
  a guard is called.
- **`last_login` stopped moving** for any project supplying
  `GRANTOR_ESTABLISH_SESSION`, because `login()` is what fires
  `user_logged_in`.
- **Account linking left no timestamp.** `update_fields` makes Django skip
  `auto_now` columns, so the row that had just acquired an identity was the
  one row with no record of when.
- **The ID-token cookie was written even when the project manages its own.**
  Both writes used one name and disagreed about lifetime, so ordering
  decided which won. Ordering is not a contract.

### Added

- `GRANTOR_COOKIE_SAMESITE`. `Lax` remains the default and is what the
  callback needs, but this library supports a front end on another origin,
  and that is the shape that needs `None; Secure`.
- `grantor_django.urls.sign_in_urls` — `start` and `callback` only, for a
  project whose sign-out is its own, **carrying its own `app_name`**. The
  namespace is load-bearing and a consumer assembling their own subset gets
  a silently wrong redirect URI; an export nobody can get wrong beats a
  warning in the documentation.

### `grantor-django[admin]`

A Django admin with no local password at all.

- `GrantorAdminSite` — the login view **redirects to the issuer**; Django's
  password form is replaced, not hidden, because a hidden form is a form
  somebody finds.
- `is_staff` / `is_superuser` are set from `GRANTOR_ADMIN_ROLE` on every
  sign-in, **including to `False`**. A role revoked at the issuer takes
  effect at the next sign-in, and the local record says so rather than
  keeping a stale flag.
- Admin users are created with an unusable password, and **a refused person
  leaves no record at all** — only an account that already exists has its
  flags corrected on the way out.
- Signing out of the admin **ends the issuer session too**.
- A documented break-glass path, `manage.py grantor_break_glass`, behind
  two deliberate acts: the command hands out a password **and `is_staff`**,
  and `GRANTOR_ADMIN_BREAK_GLASS = True` decides whether any form will take
  one. Both grants are needed — Django's admin form rejects a non-staff
  user before it reads the password, and an admin installed as designed has
  no staff rows at all. `--close` undoes both. `--create` provisions an
  account when there is nobody left to unlock, and only when asked.
  It prints how to close it, that the setting is a **Django setting and not
  an environment variable**, whether `ModelBackend` is even installed, and
  what to read in the audit trail afterwards.

### `grantor-django[drf]`

A DRF API that answers to a Grantor access token.

- `GrantorJWTAuthentication` — verified by signature against JWKS, with
  **the audience being this API**, from `GRANTOR_AUDIENCE`. There is no
  fallback to `GRANTOR_CLIENT_ID`: a fallback would be silently accepted by
  everyone who forgot to set it and would undo the one check this module
  exists for.
- `HasGrantorScope("things:write")` and `HasGrantorRole("admin")`.
- `roles` read as a flat array at the top level. `permissions` is not read
  from a token — it lives on userinfo only.
- A caller needs no local record: the default principal is a `GrantorUser`
  built from the claims. `GRANTOR_DRF_USER_RESOLVER` maps onto a local row
  instead, and `grantor_django.drf.resolve_local_user` is a ready-made one.
- A token that is not shaped like a JWT is **declined locally, before any
  network call** — another authenticator's opaque credential must not
  become a 503 about the identity provider.
  `GRANTOR_DRF_IGNORE_TOKEN_PREFIXES` declines by prefix as well.
- An unreachable issuer answers **503, not 401** — it is not the caller's
  fault and re-authenticating will not help.
- `GRANTOR_HTTP_CLIENT_FACTORY` supplies a configured `httpx.Client` — a
  proxy, a private CA, a client certificate — for every request this
  package makes, so the sign-in half and the resource server cannot end up
  configured differently.

### `grantor-django`

Sign in with Grantor, link on `sub`, sign out properly.

- `grantor_django.urls` — `/sso/start`, `/sso/callback`, `/sso/logout`,
  mounted wherever the project likes. **The redirect URI is derived from the
  URLconf**, so moving the mount point cannot leave a setting disagreeing
  with it.
- `GrantorBackend` — links on `sub`; the email fallback is used **exactly
  once**, **only when `email_verified is True`**, and **only on an account
  that is not already linked**. Provisioning unknown people is off unless
  `GRANTOR_CREATE_UNKNOWN_USERS` asks for it.
- `sub` lives on a model the host project owns, found through
  `GRANTOR_SUBJECT_FIELD` (`"profile.grantor_sub"` reaches through a
  relation). The library ships no migration for a table it does not own.
- **The round-trip secrets ride in a signed, short-TTL cookie, not the
  session**, so a sign-in begun on one node finishes on another. `SameSite`
  is `Lax` because the callback is a top-level cross-site redirect.
- Sign-out drops the local session **first**, then redirects to the issuer
  with the `id_token_hint`. POST only.
- Serves the **other** Django shape too: a browser application on its own
  origin, with a session that is not Django's.
  `GRANTOR_FRONTEND_BASE_URL` makes `next` a path resolved against it — a
  narrower promise than "same host", since no value can name a host at all.
  `GRANTOR_ESTABLISH_SESSION` replaces `login()` with a project's own
  scheme, receiving the response and the issuer's tokens so it can set its
  own cookies. `GRANTOR_ERROR_PARAM` keeps the query-parameter name a
  project's front end already reads.
- A Django system check fails the boot on a missing or malformed setting,
  reporting every problem at once — and asks only for what this project
  actually uses, so a resource server is never made to name a callback.
- `GRANTOR_ENABLED = False` supports a dark deploy: nothing is required of
  a configuration nobody is using yet, and **all three** routes answer 404
  rather than 500 — sign-out included, since it is the one that could
  otherwise end a real session at the issuer while the feature is off.
  Anything that *is* set is still checked.

### `grantor`

The protocol core, with every pure step of the flow as public API rather
than a private helper.

- `discover` / `async_discover`, cached ~1h per issuer. **A document whose
  `issuer` claim disagrees with the configured issuer is refused**, not
  warned about.
- `generate_pkce`, `challenge_for` — S256 only. There is no way to express
  a request without PKCE, because this issuer accepts none.
- `build_authorization_url`, `exchange_code_request`, `refresh_token_request`,
  `userinfo_request`, `revocation_request`, `build_end_session_url` — pure,
  public, and composable by an adapter that is not this repository's.
- `verify_id_token`, `verify_access_token`, `decode_and_verify`,
  `check_nonce`. Signing algorithms are pinned from discovery **and
  intersected with an asymmetric allowlist**, so a published public key can
  never be used as an HMAC secret.
- `JwksCache` — an unknown `kid` refetches once, then rejects. A rotation is
  not an outage and a stream of junk tokens is not an amplifier.
- `parse_error` / `normalize_error` — **both** issuer error envelopes, the
  RFC shape and the management envelope, reduced to one vocabulary.
- `GrantorClient` and `AsyncGrantorClient`, thin shells on `httpx`.

## 0.1.0a0

The names claimed, and nothing else. Two importable packages with no
behaviour, so that the repository, the gate and the release path are proven
before there is anything to get wrong.

- `grantor` — the framework-free protocol core. Empty.
- `grantor-django` — the Django half, with `[drf]` and `[admin]` extras.
  Empty.
- Python 3.10+, Django 4.2 LTS and 5.x.
- Published by PyPI Trusted Publishing from a tag. No token exists.
  **Two environments, `pypi-grantor` and `pypi-grantor-django`** — PyPI keys
  a pending publisher on (owner, repository, workflow, environment) and the
  project name is not part of that key, so one environment for both is a
  duplicate registration and the second is refused.
