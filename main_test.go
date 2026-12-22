package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const firing = `{"status":"firing","labels":{"alertname":"High latency","service":"example","environment":"demo","user":"private"},"annotations":{"description":"hidden"}}`

func group(items ...string) string { return `{"alerts":[` + strings.Join(items, ",") + `]}` }

func fixture(t *testing.T) *relay {
	t.Helper()
	t.Setenv("WEBHOOK_TOKEN", strings.Repeat("x", 32))
	t.Setenv("TELEGRAM_BOT_TOKEN", "1:fixture")
	t.Setenv("TELEGRAM_CHAT_ID", "-42")
	t.Setenv("ALERT_NAMES", "High latency\nLow disk")
	t.Setenv("ALERT_SERVICE", "example")
	t.Setenv("ALERT_ENVIRONMENT", "demo")
	t.Setenv("CHANNEL_NAME", "test")
	r, err := fromEnv()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func submit(r *relay, body string, auth ...string) int {
	req := httptest.NewRequest("POST", "/signoz", strings.NewReader(body))
	for _, value := range auth {
		req.Header.Add("Authorization", value)
	}
	rec := httptest.NewRecorder()
	r.handler().ServeHTTP(rec, req)
	return rec.Code
}

func TestDelivery(t *testing.T) {
	r := fixture(t)
	out := make(chan string, 4)
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b map[string]string
		if req.Method != "POST" || req.URL.Path != "/bot1:fixture/sendMessage" || req.Header.Get("Authorization") != "" || json.NewDecoder(req.Body).Decode(&b) != nil || b["chat_id"] != "-42" {
			t.Error("invalid Telegram request")
		}
		out <- b["text"]
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer api.Close()
	r.api = api.URL
	r.client.Transport = api.Client().Transport
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.worker(ctx) }()
	defer func() { cancel(); <-done }()
	resolved := strings.Replace(firing, "firing", "resolved", 1)
	for _, tc := range []struct{ body, want string }{
		{group(firing, resolved), "SigNoz FIRING\nHigh latency\nFiring 1 · Resolved 1"},
		{group(resolved), "SigNoz RESOLVED\nHigh latency\nFiring 0 · Resolved 1"},
		{group(strings.Replace(firing, "High latency", "[No data] Low disk", 1)), "SigNoz FIRING\n[No data] Low disk\nFiring 1 · Resolved 0"},
		{group(`{"status":"firing","labels":{"alertname":"Test Alert (test)"}}`), "SigNoz FIRING\nChannel test\nFiring 1 · Resolved 0"},
	} {
		if submit(r, tc.body, "Bearer "+strings.Repeat("x", 32)) != 202 {
			t.Fatal("rejected group")
		}
		select {
		case msg := <-out:
			if !strings.HasPrefix(msg, tc.want+"\nDEMO") || !strings.Contains(msg, " UTC") || strings.Contains(msg, "hidden") || strings.Contains(msg, "private") {
				t.Error("unexpected message")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no delivery")
		}
	}
}

func TestRejectionAndBackpressure(t *testing.T) {
	r := fixture(t)
	auth := "Bearer " + strings.Repeat("x", 32)
	body := group(firing)
	if submit(r, body) != 401 || submit(r, body, "Bearer wrong") != 401 || submit(r, body, auth, auth) != 401 || submit(r, strings.Repeat(" ", 65537), auth) != 413 {
		t.Fatal("request guard failed")
	}
	for _, invalid := range []string{"{", group(), strings.Replace(body, "demo", "other", 1), strings.Replace(body, "example", "other", 1), strings.Replace(body, "firing", "unknown", 1), strings.Replace(body, "High latency", "foreign", 1), group(firing, strings.Replace(firing, "High latency", "Low disk", 1)), strings.Replace(body, "{", `{"truncatedAlerts":1,`, 1)} {
		if submit(r, invalid, auth) != 400 {
			t.Fatal("invalid group accepted")
		}
	}
	for range cap(r.queue) {
		if submit(r, body, auth) != 202 {
			t.Fatal("queue filled early")
		}
	}
	if submit(r, body, auth) != 503 || r.dropped.Load() != 1 {
		t.Fatal("expected backpressure")
	}
}

func TestConfiguration(t *testing.T) {
	for _, key := range []string{"WEBHOOK_TOKEN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "ALERT_NAMES"} {
		t.Run(key, func(t *testing.T) {
			fixture(t)
			t.Setenv(key, "")
			if _, err := fromEnv(); err == nil {
				t.Fatal("missing setting accepted")
			}
		})
	}
}

func TestRetryPolicy(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		delay  time.Duration
	}{
		{429, `{"parameters":{"retry_after":2}}`, 2 * time.Second},
		{429, `{"parameters":{"retry_after":60}}`, 0},
		{500, `{"parameters":{"retry_after":2}}`, 0},
		{200, `{"ok":false}`, 0},
	} {
		r := fixture(t)
		api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		r.api = api.URL
		r.client.Transport = api.Client().Transport
		ok, delay := r.post(t.Context(), nil)
		api.Close()
		if ok || delay != tc.delay {
			t.Fatal("incorrect retry decision")
		}
	}
}

func TestGuidance(t *testing.T) {
	t.Setenv("ALERT_RUNBOOK", "https://ops.example/runbook")
	t.Setenv("ALERT_GUIDANCE", `{"High latency":{"severity":"warning","action":"Check queues."}}`)
	r := fixture(t)
	msg, ok := r.message([]byte(group(firing)))
	if !ok || !strings.Contains(msg, "DEMO WARNING") || !strings.Contains(msg, "Check queues.\nhttps://ops.example/runbook") {
		t.Fatal(msg)
	}
	msg, _ = r.message([]byte(group(strings.Replace(firing, "High latency", "[No data] High latency", 1))))
	if !strings.Contains(msg, "health is unknown") || strings.Contains(msg, "Check queues.") {
		t.Fatal(msg)
	}
}
