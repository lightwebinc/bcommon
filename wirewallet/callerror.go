package wirewallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"
)

// MaxAnswer bounds a wallet's answer on the plain wire, as jsonwallet's.
const MaxAnswer = 64 << 20

var (
	// ErrPolicy is a call the wallet's side would not run for this caller
	// (HTTP 401 or 403): a gate's policy, a ceiling, the caller's own
	// authentication, or a gate's refusal rate. Not a malformed request; a
	// ceiling or rate refusal may pass later, so read CallError.Reason
	// before asking again.
	ErrPolicy = errors.New("wirewallet: refused by policy")
	// ErrBadRequest is a call the wallet's side could not read: arguments
	// that do not decode, an unknown call, a frame too large (HTTP 400,
	// 404, 405, 413).
	ErrBadRequest = errors.New("wirewallet: bad request")
)

// CallError is a call the wallet's side answered with an HTTP status other
// than 200, and the reason its body gave. errors.Is tells a policy refusal
// (ErrPolicy) from a request the other end could not read (ErrBadRequest);
// any other status, such as a gate that could not record the call, is
// neither.
type CallError struct {
	Call   string
	Status int
	Reason string
}

func (e *CallError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("%s: %d", e.Call, e.Status)
	}
	return fmt.Sprintf("%s: %d %s", e.Call, e.Status, e.Reason)
}

// Is makes errors.Is(err, ErrPolicy) and errors.Is(err, ErrBadRequest)
// follow the status.
func (e *CallError) Is(target error) bool {
	switch target {
	case ErrPolicy:
		return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden
	case ErrBadRequest:
		switch e.Status {
		case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
			return true
		}
	}
	return false
}

func callError(name string, status int, body []byte) *CallError {
	if len(body) > maxRefusal {
		body = body[:maxRefusal]
	}
	return &CallError{Call: name, Status: status, Reason: strings.TrimSpace(string(body))}
}

// plainWire is the HTTP wire as the SDK's client speaks it, but a status
// other than 200 keeps the body's reason (a *CallError) instead of only the
// status line.
type plainWire struct {
	originator string // sent when a call names none
	base       string
	client     *http.Client
}

func (w *plainWire) TransmitToWallet(ctx context.Context, message []byte) ([]byte, error) {
	f, err := serializer.ReadRequestFrame(message)
	if err != nil {
		return nil, fmt.Errorf("wirewallet: %w", err)
	}
	name, ok := callName[substrates.Call(f.Call)]
	if !ok {
		return nil, errors.New("wirewallet: unknown call")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.base+"/"+name, bytes.NewReader(f.Params))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	originator := f.Originator
	if originator == "" {
		originator = w.originator
	}
	if originator != "" {
		req.Header.Set("Origin", originator)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
		return nil, fmt.Errorf("wirewallet: %w", callError(name, resp.StatusCode, body))
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxAnswer {
		return nil, fmt.Errorf("wirewallet: %s: the wallet's answer is over %d bytes", name, MaxAnswer)
	}
	return out, nil
}
