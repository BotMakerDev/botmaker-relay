# BotMaker accounts in Grafana

Import [botmaker.json](botmaker.json) into a private, administrator-only Grafana instance.
It joins Firebase Authentication users and Pilot accounts by UID. No user sync, plugin on the
relay, or public database port is needed. The dashboard reads current records on refresh.

## PostgreSQL

1. As the database administrator, run [views.sql](views.sql) with psql in the `botmaker` database.
   The script creates the `pilot_dashboard` login and grants SELECT on five reporting views.
   Reserve that role name for this purpose. Never use the relay writer or postgres as Grafana's login.
2. Set the role's password interactively with `\password pilot_dashboard` in psql.
3. Configure Grafana's built-in PostgreSQL source with database `botmaker` and user
   `pilot_dashboard`. Keep the connection local to the database host or use a private tunnel.
   Use **Save & test**. Do not expose port 5432 to the internet.

For the homelab, from the relay repository with the Pi's SSH destination in `PILOT_HOST`:

```sh
ssh "$PILOT_HOST" sudo docker exec -i postgres-postgres-1 psql -X -U postgres -d botmaker < docs/grafana/views.sql
ssh -t "$PILOT_HOST" sudo docker exec -it postgres-postgres-1 psql -X -U postgres -d botmaker
```

On the QR-only schema, only PC registrations exist. **Run views.sql again after the account
migration** to connect the other views. The schema indicator describes the views, not whether
the relay process has enabled Firebase.

## Firebase Authentication

1. In Google Cloud project `botmaker-pilot`, use a dedicated service account with a custom
   project role granting only `firebaseauth.users.get`. Do not reuse the notification service
   account, the Firebase Admin SDK key or the desktop OAuth client.
2. Install Grafana's **Infinity** plugin (`yesoreyeram-infinity-datasource`). Add an Infinity
   source using **OAuth2 → JWT**. Use the service account email and its private key in
   Grafana's secure fields, token URL `https://oauth2.googleapis.com/token`, scope
   `https://www.googleapis.com/auth/identitytoolkit`. Restrict allowed hosts to
   `https://identitytoolkit.googleapis.com`. Keep credentials out of exports and Git.
3. In **Dashboards → New → Import**, upload the JSON and select both sources. Restrict
   access to the data sources as well as the dashboard. Anyone who can query the Infinity
   source may be able to read user information beyond the displayed fields.

## Reading the dashboard

- Filter the accounts table by email and use the UID in the PC and device column filters.
  An empty relay side can mean the user has only signed into Firebase. A relay-only record
  can also indicate incomplete Firebase results. The query requests up to five pages of
  1,000 users. Check pagination before interpreting a missing user in a larger project.
- **Last seen** is a stored timestamp, not a live socket check. **Access** shows approved
  PC and device pairs. The relay cannot read run details. Open BotPilot for those.
- The tables contain personal data. Do not publish snapshots or enable anonymous access.

References: [Firebase account listing](https://docs.cloud.google.com/identity-platform/docs/reference/rest/v1/projects.accounts/batchGet),
[Infinity Google JWT setup](https://grafana.com/docs/plugins/yesoreyeram-infinity-datasource/latest/examples/examples/google-sheets/),
[Grafana PostgreSQL setup](https://grafana.com/docs/grafana/latest/datasources/postgres/configure/).
