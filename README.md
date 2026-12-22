# BotMaker Pilot relay

The relay connects outbound Studio and BotPilot sockets and serves the browser client at
`/p/<pcId>`. See [the transport design](docs/spec.md) for QR pairing and push delivery.

## Optional accounts

Set `RELAY_FIREBASE_PROJECT_ID=botmaker-pilot` to enable the account socket at
`/relay/account`. The relay checks Firebase ID tokens against that project and fetches
Google's public signing keys. The project ID is public. `RELAY_FCM_KEY_FILE` is separate
and supplies push credentials only.

A browser always sends an `Origin` header, so only these pages may open the account socket:
`https://botmakerhub.com`, `https://www.botmakerhub.com`, `https://botmakerdev.github.io`,
`https://pilot.botmakerhub.com` (the Pilot web client) and `https://localhost` (the BotPilot app's WebView).
`RELAY_ACCOUNT_ORIGINS`, a comma-separated list of exact origins, replaces that list. A request with no `Origin` is
Studio and always passes. Any other page gets 403 before the upgrade, and the relay logs `account-origin-refused`.

The website's *Send to my PC* is one account-socket message that needs no device:
`{"type":"send","v":1,"pcId":…,"repo":"<owner>/<name>"}`. The relay answers `sent`, or `error` of `send` with reason
`bad-repo`, `not-yours` (another account's PC or an unknown one), `offline` or `busy`. `busy` means more than 10
sends from the account in an hour, or a second send to that PC within 30 s; these caps are kept in memory. The PC's
control socket gets `{"type":"open-bot","v":1,"repo":…}`. The core checks the bot against the signed catalog, and
Studio asks before fetching anything. The relay logs `bot-sent` with the `pcId` only, never the repository.

With the project ID unset, QR pairing still works and the relay logs `accounts-disabled`.
With it set, look for `accounts-enabled` at startup. `/health` answers
`{"ok":…,"v":1,"db":…,"accounts":…,"keys":…}`: `ok` and `db` false when PostgreSQL does not answer, `accounts`
whether the account socket is on, `keys` false while Google's signing keys cannot be fetched. It is cached for
10 seconds and names no account. It still does not prove that a sign-in works end to end. Sign in on Studio and a phone, then check that the phone
lists the PC. See [BotPilot privacy](https://botmakerhub.com/privacy/) for retention and deletion.

## Private account dashboard

The [Grafana dashboard](docs/grafana/README.md) combines Firebase sign-ins with PostgreSQL
PC registrations, devices and approvals. It runs separately from the public relay.

## Building a release

Run `mvn -B verify` with Java 25 and Docker for the PostgreSQL tests.
`DevRelay`, in the test code, is a relay in memory whose test users sign in with no password; `tools/phone.mjs` of the
umbrella repo starts it to try the phone app. Its signing key is made at each start and no other relay trusts it.

The [image workflow](.github/workflows/image.yml) checks out BotMakerDev/botmaker-app
at the full commit in `pilot.ref`. Publish that commit before building the image.
For browser sign-in, set the relay repository's GitHub Actions variables `VITE_FIREBASE_API_KEY`
and `VITE_FIREBASE_APP_ID` to the Firebase web app configuration before building. Both values
are public in the bundle. Keep service account credentials out of these variables.
Without the API key the browser offers QR pairing only. The Android app
uses its native Firebase configuration.

Check the image and account configuration before tagging a release. The deployment
tracks `:stable` automatically.
