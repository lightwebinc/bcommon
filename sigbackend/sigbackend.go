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
	// Go is go-sdk's built-in pure-Go signer and verifier.
	Go Backend = "go"
	// Native is GoBDK's libsecp256k1 (build tag bdk, cgo).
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
// Call it at startup, before flags are parsed (Parse knows a name only once
// it is registered).
func Register(name Backend, v Verifier) error {
	mu.Lock()
	defer mu.Unlock()
	switch name {
	case "", Go, Native:
		return fmt.Errorf("sigbackend: the name %q is taken", name)
	}
	if v == nil {
		return fmt.Errorf("sigbackend: the verifier for %q is nil", name)
	}
	if _, ok := extra[name]; ok {
		return fmt.Errorf("sigbackend: %q is registered already", name)
	}
	extra[name] = v
	order = append(order, name)
	return nil
}

// NativeAvailable reports whether the native backend is compiled into this
// binary.
func NativeAvailable() bool { return nativeAvailable }

// Available lists the backends this binary can install: Go, those
// registered, and Native when it is compiled in.
func Available() []Backend {
	mu.Lock()
	defer mu.Unlock()
	return availableLocked()
}

func availableLocked() []Backend {
	bs := append([]Backend{Go}, order...)
	if nativeAvailable {
		bs = append(bs, Native)
	}
	return bs
}

// Parse reads a flag value: exactly a backend's name. It does not say
// whether the native backend is compiled in; Install does.
func Parse(s string) (Backend, error) {
	mu.Lock()
	defer mu.Unlock()
	b := Backend(s)
	if _, ok := extra[b]; ok || b == Go || b == Native {
		return b, nil
	}
	return "", fmt.Errorf("sigbackend: unknown backend %q (this binary has %v)", s, availableLocked())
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

// InstallBest installs Native when it is compiled in and Go otherwise, and
// returns the choice. It is not a reset: Install(Go) puts go-sdk's own path
// back.
func InstallBest() Backend {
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
