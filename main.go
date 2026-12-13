// Command signoz-telegram-relay forwards grouped webhook notifications to one Telegram chat.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

type relay struct {
	auth                                          [sha256.Size]byte
	bot, chat, api, channel, environment, service string
	rules                                         map[string]bool
	queue                                         chan string
	client                                        *http.Client
	delivered, failed, dropped                    atomic.Uint64
}

func fromEnv() (*relay, error) {
	token := os.Getenv("WEBHOOK_TOKEN")
	r := &relay{
		auth: sha256.Sum256([]byte(token)), bot: os.Getenv("TELEGRAM_BOT_TOKEN"), chat: os.Getenv("TELEGRAM_CHAT_ID"),
		api: "https://api.telegram.org", channel: os.Getenv("CHANNEL_NAME"),
		environment: os.Getenv("ALERT_ENVIRONMENT"), service: os.Getenv("ALERT_SERVICE"),
		rules: make(map[string]bool), queue: make(chan string, 64),
		client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._~+/-]{32,}=*$`).MatchString(token) {
		return nil, errors.New("invalid WEBHOOK_TOKEN")
	}
	if !regexp.MustCompile(`^[1-9][0-9]*:[A-Za-z0-9_-]+$`).MatchString(r.bot) {
		return nil, errors.New("invalid TELEGRAM_BOT_TOKEN")
	}
	if !regexp.MustCompile(`^(-?[1-9][0-9]*|@[a-zA-Z][a-zA-Z0-9_]{4,31})$`).MatchString(r.chat) {
		return nil, errors.New("invalid TELEGRAM_CHAT_ID")
	}
	for line := range strings.SplitSeq(os.Getenv("ALERT_NAMES"), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		if len(name) > 256 {
			return nil, errors.New("alert name exceeds 256 bytes")
		}
		r.rules[name] = true
	}
	if len(r.rules) == 0 {
		return nil, errors.New("missing ALERT_NAMES")
	}
	return r, nil
}

// Only approved titles and counts leave the relay. Ignore annotations, links and extra labels.
func (r *relay) message(body []byte) (string, bool) {
	var p struct {
		Alerts []struct {
			Status string
			Labels map[string]string
		}
		TruncatedAlerts int
	}
	if json.Unmarshal(body, &p) != nil || len(p.Alerts) == 0 || p.TruncatedAlerts != 0 {
		return "", false
	}
	name := p.Alerts[0].Labels["alertname"]
	test := r.channel != "" && name == "Test Alert ("+r.channel+")"
	title := name
	if test {
		title = "Channel test"
	} else if !r.rules[strings.TrimPrefix(name, "[No data] ")] {
		return "", false
	}
	firing := 0
	for _, a := range p.Alerts {
		if a.Labels["alertname"] != name {
			return "", false
		}
		if !test && ((r.service != "" && a.Labels["service"] != r.service) || (r.environment != "" && a.Labels["environment"] != r.environment)) {
			return "", false
		}
		switch a.Status {
		case "firing":
			firing++
		case "resolved":
		default:
			return "", false
		}
	}
	state := "RESOLVED"
	if firing > 0 {
		state = "FIRING"
	}
	return fmt.Sprintf("SigNoz %s\n%s\nFiring %d · Resolved %d", state, title, firing, len(p.Alerts)-firing), true
}

func (r *relay) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"queued": len(r.queue), "delivered": r.delivered.Load(), "failed": r.failed.Load(), "dropped": r.dropped.Load()}); err != nil {
			log.Print("health response interrupted")
		}
	})
	mux.HandleFunc("POST /signoz", r.receive)
	return mux
}

func (r *relay) receive(w http.ResponseWriter, req *http.Request) {
	scheme, token, ok := strings.Cut(req.Header.Get("Authorization"), " ")
	digest := sha256.Sum256([]byte(token))
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(req.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(digest[:], r.auth[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 64<<10))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	msg, valid := r.message(body)
	if !valid {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case r.queue <- msg:
		w.WriteHeader(http.StatusAccepted)
	default:
		r.dropped.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (r *relay) worker(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case msg := <-r.queue:
			if r.deliver(ctx, msg) {
				r.delivered.Add(1)
			} else {
				r.failed.Add(1)
				log.Print("Telegram delivery failed")
			}
		}
	}
}

func main() {
	r, err := fromEnv()
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: ":8443", Handler: r.handler(), MaxHeaderBytes: 8 << 10, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go r.worker(ctx)
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS("tls/tls.crt", "tls/tls.key") }()
	select {
	case err := <-done:
		log.Fatal(err)
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			log.Print("shutdown timed out")
		}
	}
}
