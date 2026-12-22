# SigNoz Telegram Relay

A small HTTPS service that forwards grouped SigNoz webhooks to one Telegram chat.
It uses the Go standard library, a single delivery worker and an in-memory queue.

Each notification includes the approved alert name, group counts, configured
environment and UTC time. Local guidance supplies severity and next steps.
The relay ignores incoming annotations, links and extra labels.

```text
SigNoz FIRING
High latency
Firing 2 · Resolved 1
STAGING WARNING · 2026-12-22 13:18 UTC
Check queues.
```

## Compile

Use Go 1.25 or later. The race detector needs a C compiler. Tests use a local
Telegram stub and require no credentials.

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/relay .
```

To cross-compile for Linux on ARM64, run

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bin/relay-arm64 .
```

## Configure

Create a bot with [BotFather](https://t.me/BotFather). Start a conversation
with it or add it to a chat where it can send messages. Generate a separate
webhook secret with `openssl rand -hex 32`. Inject credentials through your
service manager or secret store.

| Environment variable | Value |
| --- | --- |
| `WEBHOOK_TOKEN` | Required. Random bearer token of at least 32 characters. |
| `TELEGRAM_BOT_TOKEN` | Required. BotFather token used only for outgoing requests. |
| `TELEGRAM_CHAT_ID` | Required. Signed numeric chat ID or public channel username such as `@example_channel`. |
| `ALERT_NAMES` | Required. Exact alert names, one per line, up to 256 bytes each. |
| `CHANNEL_NAME` | Optional. Enables the SigNoz channel test named `Test Alert (<channel name>)`. |
| `ALERT_GUIDANCE` | Optional JSON keyed by approved name, e.g. `{"High latency":{"severity":"warning","action":"Check queues."}}`. Use warning or critical and up to 512 bytes of action text. |
| `ALERT_RUNBOOK` | Optional fixed HTTPS link for firing groups. |
| `ALERT_SERVICE` | Optional. Require the same `service` label on every regular alert. |
| `ALERT_ENVIRONMENT` | Optional. Require the same `environment` label on every regular alert. |

For example, after setting the tokens and chat ID, configure
two rules and start the binary from a directory containing `tls/tls.crt` and
`tls/tls.key`. The certificate chain must be trusted by the webhook sender
and cover the relay hostname. Restrict key access to the service account.

```sh
export ALERT_NAMES='High latency
Low disk'
export CHANNEL_NAME=operations
./bin/relay
```

## Run in a container

The image runs as UID and GID 65532. Grant that identity read access to the
mounted certificate and key. Export the variables above in the launching
environment. This example binds to loopback for local checks.

```sh
docker build -t signoz-telegram-relay .
docker run -d --name relay --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8443:8443 -v "$PWD/tls:/tls:ro" \
  -e WEBHOOK_TOKEN -e TELEGRAM_BOT_TOKEN -e TELEGRAM_CHAT_ID \
  -e ALERT_NAMES -e CHANNEL_NAME -e ALERT_SERVICE -e ALERT_ENVIRONMENT \
  signoz-telegram-relay
```

For a remote sender, expose port 8443 on a restricted network reachable by
SigNoz. Allow outbound HTTPS to `api.telegram.org` and DNS resolution.

## Connect SigNoz

1. Check `GET /healthz` from the sender's network using the certificate hostname.
2. Add a Webhook notification channel. Set the name to match `CHANNEL_NAME`
   and use a URL such as `https://relay.example.org:8443/signoz`.
3. Configure bearer authentication with `WEBHOOK_TOKEN`. In versions with
   username and password fields, leave username empty and enter the token
   alone as the password. Enable resolved notifications.
4. Group by `alertname`. Send a channel test and confirm receipt in Telegram.
   The named test bypasses the rule and label filters and emits a fixed
   “Channel test” title. Unset `CHANNEL_NAME` to disable this special case.

The receiver accepts a JSON object with a nonempty `alerts` array. Each
item must have a status of `firing` or `resolved` and the same approved
`labels.alertname`. The `[No data] ` prefix is recognized automatically.
Any firing item keeps the group in the firing state.

## Operate

```sh
curl --fail https://relay.example.org:8443/healthz
docker logs --tail 50 relay
docker stats --no-stream relay
docker stop relay
docker start relay
```

Health reports queue depth and process-lifetime counts of delivered, failed
and dropped messages. Monitor those counters separately from HTTP health.
A 202 acknowledges queue admission. Delivery completes when Telegram replies
with HTTP 200 and `ok: true`. A full 64-message queue returns 503. Invalid
credentials return 401, oversized bodies above 64 KiB return 413 and malformed,
truncated or unapproved groups return 400.

The worker retries only explicit Telegram rate limits with a delay of 1–30
seconds, up to three attempts total. Network failures have an uncertain outcome.
The relay has no persistent storage or deduplication. Restarts can lose pending
messages. Drain traffic and check the queue before maintenance.

Restart after replacing TLS files. Recreate the container after changing
environment variables or rebuilding the image. Rotate the webhook token on
both ends together and repeat the channel test.
