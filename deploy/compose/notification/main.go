package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// maxBody bounds the bodies read, in both directions.
	maxBody = 64 << 10
	// resolveTimeout ends a hook call before auth1's own 10 s limit on a send.
	resolveTimeout = 5 * time.Second
	// capacity is how many requests are remembered; the oldest is forgotten first.
	capacity = 1000
)

// deliveryRequest is the contract's DeliveryRequest, as far as the fake uses it.
type deliveryRequest struct {
	RequestID string         `json:"request_id"`
	Type      string         `json:"type"`
	Channel   string         `json:"channel"`
	Locale    string         `json:"locale"`
	Recipient string         `json:"recipient"`
	Variables map[string]any `json:"variables"`
	Deadline  *time.Time     `json:"deadline"`
}

// resolveRequest is the contract's ResolveRequest.
type resolveRequest struct {
	RequestID  string   `json:"request_id"`
	Type       string   `json:"type"`
	References []string `json:"references"`
}

// message is a resolved message, in the shape of the capture adapter's GET /dev/messages.
type message struct {
	RequestID  string         `json:"request_id"`
	Type       string         `json:"type"`
	Channel    string         `json:"channel"`
	Locale     string         `json:"locale"`
	To         string         `json:"to"`
	Variables  map[string]any `json:"variables"`
	Deadline   *time.Time     `json:"deadline,omitempty"`
	CapturedAt time.Time      `json:"captured_at"`
}

// accepted is a request answered 202; msg is nil when a closed reference dropped it.
type accepted struct {
	id   string
	body []byte
	msg  *message
}

type service struct {
	hook     string // the resolver hook's URL
	identity string // the workload identity sent, as a mesh sidecar would send it
	client   *http.Client

	mu       sync.Mutex
	seen     []accepted        // oldest first
	received []json.RawMessage // the bodies as they arrived, oldest first
}

func newService(auth1URL, identity string) *service {
	return &service{
		hook:     strings.TrimSuffix(auth1URL, "/") + "/v1/hooks/delivery/resolve",
		identity: identity,
		client:   &http.Client{Timeout: resolveTimeout},
	}
}

func (s *service) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", s.accept)
	mux.HandleFunc("GET /messages", s.messages)
	mux.HandleFunc("GET /requests", s.requests)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// accept answers 202 for a request it has kept or dropped, 409 for another body under a known id
// and 503, so that auth1 sends it again, when the hook did not resolve it.
func (s *service) accept(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	s.receive(body)
	var req deliveryRequest
	if err != nil || json.Unmarshal(body, &req) != nil || req.RequestID == "" || req.Type == "" || req.Recipient == "" {
		http.Error(w, "not a delivery request", http.StatusBadRequest)
		return
	}
	if status := s.known(req.RequestID, body); status != 0 {
		w.WriteHeader(status)
		return
	}
	refs := references(req)
	values, err := s.resolve(r.Context(), req, refs)
	if err != nil {
		log.Printf("%s: %v", req.RequestID, err)
		http.Error(w, "references not resolved", http.StatusServiceUnavailable)
		return
	}
	a := accepted{id: req.RequestID, body: body}
	if closed := slices.IndexFunc(refs, func(ref string) bool { _, ok := values[ref]; return !ok }); closed >= 0 {
		log.Printf("%s: dropped, %s is closed", req.RequestID, refs[closed])
	} else {
		a.msg = &message{
			RequestID: req.RequestID, Type: req.Type, Channel: req.Channel, Locale: req.Locale,
			To: values[req.Recipient], Variables: substitute(req.Variables, values),
			Deadline: req.Deadline, CapturedAt: time.Now().UTC(),
		}
		log.Printf("%s: kept %s", req.RequestID, req.Type)
	}
	w.WriteHeader(s.keep(a))
}

// receive remembers body as it arrived, before anything of it is resolved, whatever becomes of it.
func (s *service) receive(body []byte) {
	if !json.Valid(body) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.received) == capacity {
		s.received = slices.Delete(s.received, 0, 1)
	}
	s.received = append(s.received, body)
}

// requests answers the delivery requests received, oldest first, with their references unresolved.
func (s *service) requests(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := append([]json.RawMessage{}, s.received...)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"requests": out})
}

// known returns the answer to a request already accepted, 0 for a new one.
func (s *service) known(id string, body []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.knownLocked(id, body)
}

func (s *service) knownLocked(id string, body []byte) int {
	i := slices.IndexFunc(s.seen, func(a accepted) bool { return a.id == id })
	switch {
	case i < 0:
		return 0
	case bytes.Equal(s.seen[i].body, body):
		return http.StatusAccepted
	default:
		return http.StatusConflict
	}
}

// keep remembers a, unless the same id was accepted while a was being resolved, and returns the
// answer.
func (s *service) keep(a accepted) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if status := s.knownLocked(a.id, a.body); status != 0 {
		return status
	}
	if len(s.seen) == capacity {
		s.seen = slices.Delete(s.seen, 0, 1)
	}
	s.seen = append(s.seen, a)
	return http.StatusAccepted
}

// messages answers the messages kept for ?to=, newest first; every message without it.
func (s *service) messages(w http.ResponseWriter, r *http.Request) {
	to := r.URL.Query().Get("to")
	out := []message{}
	s.mu.Lock()
	for _, a := range slices.Backward(s.seen) {
		if a.msg != nil && (to == "" || a.msg.To == to) {
			out = append(out, *a.msg)
		}
	}
	s.mu.Unlock()
	writeJSON(w, map[string]any{"messages": out})
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(body) // fails only on a gone client
}

// resolve asks auth1's hook for the values of refs.
func (s *service) resolve(ctx context.Context, req deliveryRequest, refs []string) (map[string]string, error) {
	body, err := json.Marshal(resolveRequest{RequestID: req.RequestID, Type: req.Type, References: refs})
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, s.hook, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("X-Forwarded-Client-Cert", "URI="+s.identity)
	resp, err := s.client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the resolver hook answered %d", resp.StatusCode)
	}
	var out struct {
		Values map[string]string `json:"values"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil {
		return nil, fmt.Errorf("the resolver hook's answer: %w", err)
	}
	return out.Values, nil
}

// isReference reports whether v is a reference of auth1's namespace.
func isReference(v any) (string, bool) {
	ref, ok := v.(string)
	return ref, ok && strings.HasPrefix(ref, "auth1:")
}

// references returns the recipient, then the variables' references, sorted, each once.
func references(req deliveryRequest) []string {
	var refs []string
	for _, v := range req.Variables {
		if ref, ok := isReference(v); ok && ref != req.Recipient {
			refs = append(refs, ref)
		}
	}
	slices.Sort(refs)
	return append([]string{req.Recipient}, slices.Compact(refs)...)
}

// substitute returns variables with each reference replaced by its value.
func substitute(variables map[string]any, values map[string]string) map[string]any {
	out := make(map[string]any, len(variables))
	for name, v := range variables {
		if ref, ok := isReference(v); ok {
			v = values[ref]
		}
		out[name] = v
	}
	return out
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	auth1URL, identity := os.Getenv("AUTH1_URL"), os.Getenv("CALLER_IDENTITY")
	if auth1URL == "" || identity == "" {
		return errors.New("AUTH1_URL and CALLER_IDENTITY are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Addr: ":8025", Handler: newService(auth1URL, identity).routes(), ReadHeaderTimeout: 5 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
