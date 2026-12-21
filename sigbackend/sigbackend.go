// Package sigbackend selects the secp256k1 ECDSA backend go-sdk uses, for
// signature checks made directly (ec.Signature.Verify) and inside the
// script interpreter (OP_CHECKSIG, OP_CHECKMULTISIG), and for signing where
// the backend signs.
//
//   - Go: go-sdk's built-in pure-Go path. It builds everywhere, including
//     with CGO_ENABLED=0.
//   - Native: the BSV node's libsecp256k1 through go-sdk's transaction/bdk
//     adapter, for signing and verification. Compiled in only with the
//     build tag bdk, cgo, and a platform GoBDK ships a prebuilt library for
//     (Linux or macOS, amd64 or arm64).
//
// An application may add a verifier of its own under a name (Register):
// this module imports only the standard library and go-sdk, so a verifier
// from another library lives with the application that links it.
//
// The selection is process-wide: make it at startup or at the top of a
// benchmark, never while verification is running.
package sigbackend

import (
	"fmt"
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
)

// Backend names a signature backend, as a command's flag spells it.
type Backend string

const (
	// Go is go-sdk's built-in pure-Go signer and verifier. Parse also
	// takes "default" for it.
	Go Backend = "go"
	// Native is GoBDK's libsecp256k1 (build tag bdk, cgo). Parse also
	// takes "bdk" for it.
	Native Backend = "native"
)

// Verifier is the hook go-sdk calls: a 32-byte digest, a DER signature and
// a serialized public key.
type Verifier func(message, signatureDER, publicKey []byte) bool

var (
	mu      sync.Mutex
	current = Go
	extra   = map[Backend]Verifier{}
	order   []Backend
)

// Register adds a verifier under a name, for Parse, Available and Install.
// Installed, it serves both of go-sdk's verification hooks, and signing
// stays on go-sdk's built-in signer. The name must be new and v not nil.
// Call it at startup, before any Install.
func Register(name Backend, v Verifier) error {
	mu.Lock()
	defer mu.Unlock()
	switch name {
	case "", Go, Native, "default", "bdk":
		return fmt.Errorf("sigbackend: the name %q is taken", name)
	}
	if _, ok := extra[name]; ok || v == nil {
		return fmt.Errorf("sigbackend: %q is registered already, or its verifier is nil", name)
	}
	extra[name] = v
	order = append(order, name)
	return nil
}

// NativeAvailable reports whether the native backend is compiled into this
// binary.
func NativeAvailable() bool { return nativeAvailable }

// Available lists the backends compiled into this binary.
func Available() []Backend {
	mu.Lock()
	defer mu.Unlock()
	bs := append([]Backend{Go}, order...)
	if nativeAvailable {
		bs = append(bs, Native)
	}
	return bs
}

// Parse reads a flag value: a backend's name, or one of the two older
// spellings ("default" for Go, "bdk" for Native). It does not say whether
// the native backend is compiled in; Install does.
func Parse(s string) (Backend, error) {
	switch s {
	case string(Go), "default":
		return Go, nil
	case string(Native), "bdk":
		return Native, nil
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := extra[Backend(s)]; ok {
		return Backend(s), nil
	}
	return "", fmt.Errorf("sigbackend: unknown backend %q (want %q or %q)", s, Go, Native)
}

// Install selects b. Asking for Native in a binary built without it is an
// error, never a silent fallback.
func Install(b Backend) error {
	mu.Lock()
	defer mu.Unlock()
	switch b {
	case Go:
		ec.InjectExternalSignerFn(nil)
		ec.InjectExternalVerifySignatureFn(nil)
		interpreter.InjectExternalVerifySignatureFn(nil)
	case Native:
		if !nativeAvailable {
			return fmt.Errorf("sigbackend: %q is not compiled in (build with -tags bdk and cgo)", Native)
		}
		installNative()
	default:
		v, ok := extra[b]
		if !ok {
			return fmt.Errorf("sigbackend: unknown backend %q", b)
		}
		ec.InjectExternalSignerFn(nil)
		ec.InjectExternalVerifySignatureFn(v)
		interpreter.InjectExternalVerifySignatureFn(v)
	}
	current = b
	return nil
}

// InstallDefault installs Native when it is compiled in and Go otherwise,
// and returns the choice.
func InstallDefault() Backend {
	b := Go
	if nativeAvailable {
		b = Native
	}
	if err := Install(b); err != nil {
		// Unreachable: b is always an available backend.
		panic(err)
	}
	return b
}

// Name reports the installed backend.
func Name() Backend {
	mu.Lock()
	defer mu.Unlock()
	return current
}
