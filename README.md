# Componenta Auth OTP

Generic one-time-code challenges for Componenta Auth 5.

OTP is a proof mechanism, not an email-login package. Purpose and channel are
bounded extensible identifiers. Browser login binds the challenge to a
short-lived pre-authentication transaction; reauthentication binds it to the
current public AuthSession UUID.

Security properties:

- CSPRNG numeric codes: six digits by default; four and five digits remain available only as an explicit compatibility setting; for new deployments use at least six digits and retain bounded abuse limits;
- HMAC-SHA-256 verifier with challenge/purpose domain separation;
- plaintext code is never persisted;
- single-use atomic verification;
- per-challenge attempt limit;
- aggregate subject+purpose failure budget survives resend/new challenge;
- resend cooldown;
- generic public invalid-code denial;
- channel-specific evidence never upgrades itself to MFA/phishing resistance.

OTP payloads and issued codes redact the code in JSON and `var_dump` output;
the MAC calculator also redacts its key from `var_dump`. Delivery adapters
must explicitly read `OtpIssue::$code` to send a code. Generic serialization
is not a delivery format.

Revoking a challenge, including after a delivery failure, invalidates its code
while retaining the issuance history for cooldown and issuance-window limits.
Cleanup removes that history only after the maximum supported window has ended.

A successful proof resets the subject+purpose failure budget in place. The row
also coordinates concurrent issuance and verification, so it is retained after
success instead of being deleted while another operation is acquiring its lock.
The SQL lock ends with the transaction. Storage retains one budget row per used
subject+purpose pair, containing counters and coordination state, not OTP codes;
challenge cleanup does not prune these rows.

Issuance reserves attempts for each challenge under the subject+purpose lock.
The store subtracts recorded failures and other live challenges' unused
attempts from the aggregate limit across all channels. A new challenge gets
up to the configured per-challenge maximum. If no attempt is available,
issuance throws `OtpIssueThrottledException` before a code can be delivered.
Failures in one challenge spend only its own reserved attempts. Revocation,
expiry, and replacement for the same binding release unused attempts.
Failed attempts continue to count until the aggregate window resets or a
valid claim resets it.

The database schema is unchanged. Upgrade the issuance and verification
workers together and use the same aggregate limit and window for a subject
and purpose. The aggregate cap also applies to previously issued challenges,
which may exceed the new reservation budget until they expire or are used.
The public request path can still fill unreserved capacity and delay issuance
for an account. Apply abuse controls to public requests before allocating
that capacity.

A correct code is accepted only if its claim completes before the challenge
deadline, including transaction commit. A claim that finishes at or after expiry
is rejected and stays consumed; database or clock exceptions propagate.

`OtpRequestProcessor` uses
`Componenta\Identity\IdentityByIdentifierProviderInterface` for the
application's identifier lookup.

## Requirements

PHP 8.4 or newer and the coordinated Componenta Auth 5 dependencies.
`componenta/auth ^4.0.0`, `componenta/auth-session ^2.0.0` and
`componenta/auth-session-http ^4.0`. The browser transport uses
`componenta/http-csrf-middleware ^4.0.0`. Unsafe CSRF-protected requests require
valid Origin/Referer evidence and an admitted CSRF token.

Upgrade these packages together. Session issuance uses the shared Componenta
Auth session APIs. See [CHANGELOG.md](CHANGELOG.md) for migration details.

JSON response bodies use the shared `Componenta\Auth\Http\JsonResponseBody`.
Encoding and stream failures abort publication with sanitized exceptions;
credential lifecycle and compensation remain owned by the mechanism.

### Security profile and compatibility

Four- and five-digit codes remain supported for existing consumers; they are
not a recommended authentication security profile. NIST SP 800-63B-4 requires
at least six decimal digits (or equivalent) for out-of-band authentication
secrets, together with effective account-level rate limiting. It also excludes
email as an out-of-band authentication channel. Email delivery in this
application-oriented package therefore does not by itself satisfy that NIST
authenticator profile, even with longer codes. Do not represent a short or
email-delivered code as phishing-resistant or as high-assurance MFA.

See [NIST SP 800-63B-4, Authenticators](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/).

OTP browser login requires consumption of the exact pre-authentication
transaction used to bind the verified challenge. A missing or mismatched
transaction is denied and its browser binding is cleared before session issuance.

OTP issuance checks expiry after acquiring the subject lock and after inserting
the challenge, before the transaction commits. An expired write rolls back
replacement of earlier challenges. If expiry is reached after transaction
completion, the newly committed proof is invalidated but its issuance history
still counts toward resend and rate limits. Clock failures after persistence
follow the same compensation policy. No expired code is returned for delivery.

OTP verification discovers the subject/purpose lock from the initial lookup,
then re-reads the challenge and budget using current reads under the lock.
On databases supporting SELECT FOR UPDATE these reads do not use a stale
repeatable-read snapshot; SQLite relies on its acquired write lock. A failed
proof increments the aggregate budget only when the conditional challenge
update records one attempt. Revoked, exhausted or replaced challenges do not
consume another attempt. Correct claims also match the authoritative subject,
purpose, binding and verifier and use the stored attempt limit.

A correct proof that expires during its conditional consumption write remains
consumed but cannot reset the aggregate failure budget. A successful timely
claim resets the budget at the observed completion time. If COMMIT alone
subsequently delays the response past expiry, authentication is denied but the
already committed budget reset is not undone: restoring a previous budget
outside its transaction could overwrite concurrent failures.
