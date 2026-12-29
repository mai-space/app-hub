// Paket ai reicht KI-Anfragen an ein lokales Modell weiter (Protokoll § 11).
//
// Inhalte werden weder gespeichert noch protokolliert.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Message ist eine Chat-Nachricht.
type Message struct {
	Role    string   `json:"role"`
	Content string   `json:"content"`
	Images  []string `json:"images,omitempty"` // Base64 (Standard), z. B. JPEG/PNG
}

// Request ist eine Chat-Anfrage.
type Request struct {
	Model       string          `json:"model"`
	Messages    []Message       `json:"messages"`
	Format      json.RawMessage `json:"format,omitempty"`
	Temperature *float64        `json:"temperature,omitempty"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
}

// Response ist die Antwort des Modells.
type Response struct {
	Model            string
	Content          string
	PromptTokens     int
	CompletionTokens int
}

// ErrUnavailable: Modell nicht erreichbar.
var ErrUnavailable = errors.New("ai backend unavailable")

// Backend ist ein Modell-Dienst.
type Backend interface {
	Chat(ctx context.Context, r Request) (Response, error)
}

// New erzeugt ein Backend: "ollama" (Standard) oder "openai" (OpenAI-kompatibel, z. B. llama.cpp, vLLM).
func New(kind, baseURL, apiKey string, timeout time.Duration) (Backend, error) {
	c := &http.Client{Timeout: timeout}
	baseURL = strings.TrimRight(baseURL, "/")
	switch kind {
	case "", "ollama":
		return &ollama{url: baseURL, http: c}, nil
	case "openai":
		return &openAI{url: baseURL, key: apiKey, http: c}, nil
	}
	return nil, fmt.Errorf("unbekanntes KI-Backend %q", kind)
}

type ollama struct {
	url  string
	http *http.Client
}

func (o *ollama) Chat(ctx context.Context, r Request) (Response, error) {
	body := map[string]any{"model": r.Model, "messages": r.Messages, "stream": false}
	if len(r.Format) > 0 {
		body["format"] = r.Format
	}
	opts := map[string]any{}
	if r.Temperature != nil {
		opts["temperature"] = *r.Temperature
	}
	if r.MaxTokens > 0 {
		opts["num_predict"] = r.MaxTokens
	}
	if len(opts) > 0 {
		body["options"] = opts
	}
	var out struct {
		Model   string `json:"model"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		PromptEvalCount int    `json:"prompt_eval_count"`
		EvalCount       int    `json:"eval_count"`
		Error           string `json:"error"`
	}
	if err := postJSON(ctx, o.http, o.url+"/api/chat", "", body, &out); err != nil {
		return Response{}, err
	}
	return Response{Model: out.Model, Content: out.Message.Content, PromptTokens: out.PromptEvalCount, CompletionTokens: out.EvalCount}, nil
}

type openAI struct {
	url, key string
	http     *http.Client
}

func (o *openAI) Chat(ctx context.Context, r Request) (Response, error) {
	msgs := make([]map[string]any, 0, len(r.Messages))
	for _, m := range r.Messages {
		if len(m.Images) == 0 {
			msgs = append(msgs, map[string]any{"role": m.Role, "content": m.Content})
			continue
		}
		parts := []map[string]any{{"type": "text", "text": m.Content}}
		for _, img := range m.Images {
			parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]string{"url": "data:image/jpeg;base64," + img}})
		}
		msgs = append(msgs, map[string]any{"role": m.Role, "content": parts})
	}
	body := map[string]any{"model": r.Model, "messages": msgs}
	if len(r.Format) > 0 {
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "answer", "schema": r.Format}}
	}
	if r.Temperature != nil {
		body["temperature"] = *r.Temperature
	}
	if r.MaxTokens > 0 {
		body["max_tokens"] = r.MaxTokens
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := postJSON(ctx, o.http, o.url+"/v1/chat/completions", o.key, body, &out); err != nil {
		return Response{}, err
	}
	if len(out.Choices) == 0 {
		return Response{}, ErrUnavailable
	}
	return Response{Model: out.Model, Content: out.Choices[0].Message.Content, PromptTokens: out.Usage.PromptTokens, CompletionTokens: out.Usage.CompletionTokens}, nil
}

func postJSON(ctx context.Context, c *http.Client, url, key string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		// Kein Inhalt ins Log – nur der Status.
		return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// Limiter begrenzt Anfragen je Schlüssel pro Minute (gleitendes Fenster, im Speicher).
type Limiter struct {
	perMin int
	now    func() time.Time
	hits   map[string][]time.Time
	mu     chan struct{}
}

// NewLimiter erzeugt einen Begrenzer.
func NewLimiter(perMin int) *Limiter {
	l := &Limiter{perMin: perMin, now: time.Now, hits: map[string][]time.Time{}, mu: make(chan struct{}, 1)}
	return l
}

// Allow meldet, ob noch eine Anfrage erlaubt ist, und zählt sie.
func (l *Limiter) Allow(key string) bool {
	if l.perMin <= 0 {
		return true
	}
	l.mu <- struct{}{}
	defer func() { <-l.mu }()
	cut := l.now().Add(-time.Minute)
	h := l.hits[key]
	i := 0
	for i < len(h) && h[i].Before(cut) {
		i++
	}
	h = h[i:]
	if len(h) >= l.perMin {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, l.now())
	return true
}
