# Security console

A web page for running Semgrep, Checkov, and Trivy, and for reading a SonarQube summary. Sign-in uses an HttpOnly cookie. Passwords are not stored in the source.

## Start on any server

On a server that has Docker and Docker Compose:

```bash
git clone https://github.com/Soheil-TM/security-console.git
cd security-console
./scripts/init-secrets.sh
docker compose up -d --build
```

The page opens on port 8091. This Compose file is local development: `CONSOLE_ENV=development` and plain HTTP. The first account is `admin` with password `admin`. The server rejects every user API call except reading the session, refreshing it, logging out, and changing the password until that password is replaced. The new password must be at least 12 characters, typed twice. Do not expose port 8091 to an untrusted network before that change. Restarting the process or signing in again does not clear the requirement, and an existing database is never reset to password `admin`.

The console container does not mount the Docker socket. A `docker-proxy` service mounts it and exposes a restricted Docker API on an internal Compose network. The scanner worker reaches that proxy through `DOCKER_HOST` and only accepts approved scan jobs from the console. Semgrep, Checkov, Trivy, and the Sonar scanner each start a short-lived container from that worker.

SonarQube Community Build and its own Postgres start with the rest of the stack. The site is not published on port 9000. Only a super admin can open it from the console at `/sonar/`. SonarQube still has its own login. A one-shot `sonar-init` service changes the default `admin` password, or replaces an already changed one, writes a user token to `secrets/sonar_token.txt`, and creates the configured project. The replacement password stays in `secrets/sonar_admin_password.txt`. The scanner reads that file on every scan. The console and the scanner do not wait for this service, so Semgrep, Checkov, and Trivy still run when SonarQube setup needs attention. An admin reads that state under Sonar setup. Rotate the token there when the file is empty but SonarQube already has the token name, or when the saved token is rejected. Until the token exists, SonarQube analysis is skipped. `sonar-init` exits with an error only while SonarQube is still starting, and Docker starts it again. A finished setup stays stopped across a reboot. Elasticsearch inside SonarQube needs `vm.max_map_count` of at least 262144. The `host-setup` service sets that on the host when the current value is lower, and writes `/etc/sysctl.d/99-security-console.conf` so the next reboot keeps it. A higher value already set on the machine is left as it is. Leave a few gigabytes free on the disk. Elasticsearch stops when the disk is nearly full. Set `SONAR_PROJECT_KEY` to change the project name.

## Secrets

Create these files and keep them out of git, or run `./scripts/init-secrets.sh`:

- `secrets/console_db_password.txt`
- `secrets/console_jwt_key.txt` — at least 32 characters
- `secrets/scanner_token.txt` — shared by the console and the scanner service
- `secrets/gate_token.txt` — Bearer token for CI push-gate checks (`GATE_TOKEN_FILE`)
- `secrets/sonar_db_password.txt` — SonarQube's Postgres password
- `secrets/sonar-db.env` — the same password, for the SonarQube process
- `secrets/sonar_token.txt` — written by `sonar-init` after SonarQube is up
- `secrets/sonar_admin_password.txt` — SonarQube admin password written by `sonar-init`
- `secrets/sonar_init_status.json` — setup state for the admin page, with no secrets in it

The account is created only when the user table is empty. Startup does not change the password of an account that already exists.

## Docker

`docker compose up --build` starts the console Postgres, SonarQube and its Postgres, the scanner, and the console on port 8091. That command also loads `docker-compose.override.yml`, which publishes `8091:8080`. SonarQube stays on the Compose network.

Production is `docker-compose.yml` plus `docker-compose.production.yml`, and only those two files:

```bash
docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build
```

Do not add `docker-compose.override.yml` to that list. Compose appends port lists, so the development publish would sit beside the production one. The production command sets `CONSOLE_ENV=production` and `COOKIE_SECURE=1`, and the rendered console port is `127.0.0.1:8091:8080`. The process refuses to start in production when `COOKIE_SECURE` is not `1`. Put TLS on the proxy. Point `TRUSTED_PROXIES` at the proxy address the console sees, and configure the proxy to set `X-Forwarded-For` to the client address. The console ignores that header from every other address. It does not turn cookie security on or off from `X-Forwarded-Proto`.

```nginx
server {
    listen 443 ssl;
    location / {
        proxy_pass http://127.0.0.1:8091;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Keep port 8080 inside the container unpublished except through that proxy. Put TLS on that proxy as well. SonarQube is reached through the console at `/sonar/`, so the proxy does not need a separate port 9000.

## Security

Application controls (authentication, the password gate, CSRF, session invalidation, scanner request validation, container restrictions, and SSRF checks on clone URLs) are the same in development and production. Development may use HTTP. Production may not.

The console and the scanner are split so a request to the web process cannot call the Docker API. Scanner containers drop all Linux capabilities, set `no-new-privileges`, use a read-only root filesystem where the tool allows it, and do not receive the Docker socket or the console's secrets. Semgrep and Checkov run as uid 65534. Set `SCANNER_FORCE_ROOT=1` on the scanner if one of those images cannot run as that user. Trivy and SonarQube still run as the image user, because Trivy writes its cache and SonarQube writes the project directory.

Repository URLs may use an internal RFC1918 git server. Loopback, link-local, `100.64.0.0/10`, and known metadata addresses are rejected. Image references follow the same address rules. A short name such as `nginx:1.27` remains a Docker Hub reference. `localhost` is not an accepted registry host. Set `SCANNER_NETWORK` to a Docker network whose egress you have already filtered when the default bridge is too open.

The first password is `admin` only so a controlled first install can sign in. Change it before the console is reachable from an untrusted network. The server stores that requirement in the database, so a new browser, a restart, or a refresh cannot skip it. Secret files created by `scripts/init-secrets.sh` are mode 600. Keep `secrets/` off the web root and out of git. The console entrypoint copies them to `/run/console-secrets` for uid 10001 and does not change the host files. The scanner worker stays root and reads its own mount directly.

### Residual risks

These limits are still present after the application controls above. Passing the test suite does not remove them.

**Scanner Docker access.** The worker does not mount `/var/run/docker.sock`. It talks to Tecnativa `docker-socket-proxy` (`0.3.0`) over `DOCKER_HOST=tcp://docker-proxy:2375` on the internal `docker-control` network. The proxy enables the `containers` and `images` API groups (and denies build/events/system/swarm). Enabling `CONTAINERS` also covers paths under `/containers/...` such as exec; the proxy does **not** validate dangerous `HostConfig` fields, so a compromised worker can still create a privileged container or bind-mount the host. Do not publish port 8092 or the proxy port, and do not treat this split as a production sandbox. Prefer a Docker host dedicated to this console.

Operational mitigation: run the scanner stack on its own virtual machine, with its own Docker daemon, and point `SCANNER_URL` at that machine over a management network that users cannot reach. Keep the host socket on that virtual machine only. This repository does not create the virtual machine. Where a separate machine is not available yet, rootless Docker on the scanner host is a weaker fallback.

**Git address pinning depends on libcurl.** Clone disables HTTP redirects and passes `http.curloptResolve` for each address that was accepted. That option is honored when Git is built with libcurl, which is the normal Debian and Ubuntu `git` package. A Git build that ignores it resolves the name again at connect time, so DNS rebinding is not fully closed. Confirm the worker image's Git with `git version --build-options` and look for `libcurl`. Do not describe the pin as a complete rebinding control.

**Cloud metadata from a scanner container.** `extra_hosts` pins `metadata.google.internal` and `metadata.google` to loopback. It does not stop a raw connection to `169.254.169.254`. Block that address on the Docker host, in the `DOCKER-USER` chain, so forwarded container traffic is dropped before it leaves the bridge:

```bash
iptables -I DOCKER-USER -d 169.254.169.254/32 -j DROP
ip6tables -I DOCKER-USER -d fd00:ec2::254/128 -j DROP
```

Persist the rules with the host's firewall tool (`iptables-persistent`, `nftables`, or the cloud security group). Also drop `169.254.169.254` in the host `OUTPUT` chain if untrusted processes run outside Docker. An allow-list for the scanner network is stronger than these two drops.

### SonarQube token and project file

`sonar-scanner-cli` 12.2 reads `SONAR_TOKEN` from its process environment. It does not accept the token on stdin or from a token file of its own. Putting the value in Docker's `environment` field stores it in `docker inspect` (`Config.Env`). The worker therefore writes the token to a file in a mode `0700` directory, bind-mounts that file read-only at `/run/secrets/sonar_token` (mode `0444` so the image user can read it), and starts `/bin/sh` which exports `SONAR_TOKEN` only inside the container process. The value is not in `Config.Env` or in the process arguments. It is still in `/proc/<pid>/environ` for the life of the scan, and the file remains on the worker until the scan function returns and deletes it. Anyone who can `docker exec` into that container, or read the worker's scan directory as root while the scan is running, can read the token. That is the boundary the scanner's own configuration leaves.

Command-line `-D` properties outrank `sonar-project.properties`. The scanner command pins `sonar.host.url`, clears `sonar.scanner.proxyHost`, `proxyPort`, `proxyUser`, and `proxyPassword`, and sets `sonar.scanner.javaOpts` to the memory limit only. `truststorePath` is the image CA bundle copied to `/tmp/sonar-truststore`, and `keystorePath` is an empty keystore created in the same directory. A blank path is not used: the scanner treats it as the working directory and Java then fails with `Is a directory`. `sonar.working.directory` is `/tmp/.scannerwork`, and the repository mount is read-only. The scanner image user cannot create `.scannerwork` inside a root-owned clone. A repository file cannot replace those with another server, an HTTP proxy, a JVM proxy flag, or a private trust store. Other unpinned properties can still change. The token is not passed as `sonar.token` on the command line.

## Connections

Under **Settings → Connections**, an account with `connections.manage` can save GitLab (`kind=gitlab`), GitHub (`kind=github`, including GitHub Enterprise Server), and a private registry (`kind=registry`). The token stays on the server. Project and ad-hoc repo pickers list repositories from those git hosts; private GitHub clones use the stored PAT with `clone_style=basic`. CI auto-provision (below) still requires a GitLab integration only — there is no GitHub Actions auto-provision path.

## CI scan API (async poll)

GitLab (or other CI) can enqueue a scan with a machine token. The console runs the existing scanner pipeline; open `/scans/<id>` in the UI for the Execution Center. Do not put a GitLab Runner on this host unless you accept the security and resource trade-offs.

### Managed CI API tokens (preferred)

Admins create tokens under **Settings → CI API tokens**. The console stores only a SHA-256 hash; the full `csc_…` secret is shown once at create time. Put that value in the GitLab Group/Project CI variable `CI_SCAN_TOKEN` (masked). Revoke from the same Settings page when a runner is compromised or a job leaves the group.

### File token fallback

Compose still mounts `secrets/ci_scan_token.txt` as `CI_SCAN_TOKEN_FILE` for bootstrap and emergency use. This token is **not** the push-gate token. Env `CI_SCAN_FILE_TOKEN` defaults to `1` (file token accepted). After every GitLab CI variable that still used the file value has been switched to a Console-issued DB token, set `CI_SCAN_FILE_TOKEN=0` and rotate/replace the old file in `secrets/ci_scan_token.txt` so the file value can no longer authenticate.

Create the bootstrap file with `./scripts/init-secrets.sh` (mode 600) if you still need the fallback.

### GitLab auto-provision (preferred request shape)

Save a Console **Integration** (`kind=gitlab`) whose `base_url` matches your GitLab. The CI job sends `gitlab_base_url` + `gitlab_project_id` + `requested_sha`. The console verifies the project and commit via the GitLab API (using the Integration token), creates or reuses a Console project, and clones the **canonical** `http_url_to_repo` — never a runner-supplied URL. Group CI variables: `CONSOLE_URL` and `CI_SCAN_TOKEN` (DB-issued preferred) only. See `examples/gitlab-ci-scan.yml`.

```bash
curl -fsS -X POST "$CONSOLE_URL/api/ci/scans" \
  -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"gitlab_base_url":"https://gitlab.example","gitlab_project_id":42,"requested_sha":"'"$CI_COMMIT_SHA"'","force":true}'
```

### Legacy project slug

```bash
# Enqueue (project slug must exist; target must be one of its repos/images)
curl -fsS -X POST "$CONSOLE_URL/api/ci/scans" \
  -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"project":"my-app","target":"repo","tools":["semgrep","checkov","sonar"],"requested_sha":"'"$CI_COMMIT_SHA"'"}'
```

### Poll

```bash
curl -fsS \
  -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  "$CONSOLE_URL/api/ci/scans/<scan_id>"
```

You may send the same value as `X-CI-Scan-Token` instead of `Authorization: Bearer`.

While the scan is `queued` or `running`, `policy.pending` is true and `policy.passed` is null. When finished, `policy.passed` is a boolean. **Fail the pipeline when `policy.passed` is false.** Reasons can include `scan_failed`, `tool_failed:<name>`, `severity_critical`, `severity_high`, and `sonar_quality_gate_error`. Medium/low/info findings alone do not fail.

### Decisions from the portal

`POST /api/ci/decisions` writes decisions that people make in the portal, so Investigate, Report and the push gate show the same state. Only tokens named in `CI_DECISION_TOKEN_NAMES` (names from **Settings → CI API tokens**, separated by commas) may call it. The default is empty, which turns it off. The file token can never use it.

```bash
curl -fsS -X POST "$CONSOLE_URL/api/ci/decisions" \
  -H "Authorization: Bearer $PORTAL_TOKEN" -H "Content-Type: application/json" \
  -d '{"decisions":[{"scan_id":"<scan_id>","tool":"trivy","check":"CVE-2026-0001","path":"go.mod","status":"accepted_risk","reason":"Only reachable inside the network.","author":"person@example.com"}]}'
```

Send one of `status` (a disposition status), `finding_class` or `"note": true` for each decision, 1 to 100 in a request. A decision covers every line of that check in that file. For an image finding without a place, send an empty `path`. `assignee` is an email. With `"only_missing": true` a finding that already has a decision is left alone. The answer says how many findings each decision matched and changed. Sending the same decision again changes nothing. Only scans started through the CI API can be decided. Every change is in the audit log as `ci.decision`.

`GET /api/ci/decisions?after=<id>&after_class=<id>` gives the portal the decisions that people make here, so both sides stay the same. The same tokens may call it. It returns statuses and finding classes of projects linked to GitLab, oldest first and at most 200 of each kind, without those the portal wrote. Start with 0, then send back `after` and `after_class` from the last answer; `more` says that there is another part. `lines` counts what every line of that check in that file has now (`""` is undecided), because the portal decides about a file and not about a line. `now` is this server's clock.

## CI push gate

After a **project** scan is triaged and an admin or project lead clicks **Accept risk for push**, CI can ask whether that commit is approved.

```bash
curl -fsS \
  -H "Authorization: Bearer $(cat secrets/gate_token.txt)" \
  "https://console.example/api/security/gate?project=<project-slug>&commit=<git-sha>"
```

You may send the same value as `X-Gate-Token` instead of `Authorization: Bearer`. A normal signed-in console session also works; CI should use the gate token.

Response includes `approved_for_push` (boolean). When true, the matching risk acceptance is **consumed once** (`executed_at` is set). A second call for the same acceptance returns `approved_for_push: false`. Fingerprint mismatch (triage changed after acceptance) also denies the push. To allow another push, triage again and accept risk again on the console.

`project` is the project slug. `commit` should match the commit SHA recorded on the acceptance. Create `secrets/gate_token.txt` with `./scripts/init-secrets.sh` (mode 600); Compose mounts it as `GATE_TOKEN_FILE`.

## Health

Console and scanner expose unauthenticated `GET /health` returning `{"ok": true}` for Compose and load-balancer probes.

## Finding class

Investigate findings carry an auto `finding_class` of `security`, `quality`, or `operational` (classifier version 1). Classification is applied when findings are read. Project triage writers can **override** the class (or clear back to auto) from Investigate via `PUT` / `DELETE` `/api/security/finding-class` with a reason of at least 12 characters; overrides are stored per `project_key` + `finding_key`. Override row, history event, and generic audit write happen in one database transaction under an advisory lock. Override **events are append-only** in application paths (no update/delete API); a database administrator can still truncate tables outside the app. Manual classes are never overwritten by the auto classifier. Security and gate paths **fail closed** if class overrides cannot be loaded (HTTP 503 or denied push approval). Scan payloads expose `class_overrides_available` so the UI can distinguish override-unavailable from normal auto classification. The push gate and risk fingerprint require triage only for **security** and **operational** findings (False Positive, Accepted Risk, or Resolved with a reason). **Quality** findings stay visible but do not block `ready_for_gate` or invalidate the gate fingerprint — including when a finding is manually marked quality. Sonar hotspots are security only when expanded with `sonar_type=SECURITY_HOTSPOT` and `security_review=true`.

## Tests

Pytest targets a disposable database (`security_console_test` by default on the same Postgres instance). It never wipes the live `security_console_db`. Set `CONSOLE_DB_PASSWORD` / `CONSOLE_DB_PASSWORD_FILE` (and `CONSOLE_DB_HOST` when needed); omit `CONSOLE_DB_NAME` or set it to `security_console_test`. Do not point `DATABASE_URL` or `CONSOLE_DB_NAME` at `security_console_db`.

```bash
CONSOLE_DB_HOST=db \
CONSOLE_DB_NAME=security_console_test \
CONSOLE_DB_PASSWORD_FILE=/run/secrets/console_db_password \
CONSOLE_JWT_KEY=test-jwt-key-must-be-32-characters \
CONSOLE_ALLOW_TEST_DB_WIPE=1 \
pytest
```
