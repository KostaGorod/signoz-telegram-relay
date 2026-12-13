package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

func (r *relay) deliver(ctx context.Context, text string) bool {
	body, err := json.Marshal(map[string]string{"chat_id": r.chat, "text": text})
	if err != nil {
		return false
	}
	for attempt := 1; attempt <= 3; attempt++ {
		ok, wait := r.post(ctx, body)
		if ok || wait <= 0 || attempt == 3 {
			return ok
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return false
		}
	}
	return false
}

func (r *relay) post(ctx context.Context, body []byte) (bool, time.Duration) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.api+"/bot"+r.bot+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return false, 0
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := r.client.Do(req)
	if err != nil {
		return false, 0
	}
	defer func() { _ = res.Body.Close() }()
	var reply struct {
		OK         bool `json:"ok"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	if err != nil || len(data) > 64<<10 || json.Unmarshal(data, &reply) != nil {
		return false, 0
	}
	if res.StatusCode == http.StatusTooManyRequests && reply.Parameters.RetryAfter > 0 && reply.Parameters.RetryAfter <= 30 {
		return false, time.Duration(reply.Parameters.RetryAfter) * time.Second
	}
	return res.StatusCode == http.StatusOK && reply.OK, 0
}
