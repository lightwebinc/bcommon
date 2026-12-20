package wirewallet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// A gate's TLS layer carries confidentiality only. Its key is ECDSA P-384,
// self-issued; a client trusts exactly the keys whose SubjectPublicKeyInfo
// SHA-384 it holds as pins, and nothing else: no authority, no name, no
// dates. Who the wallet is, is proved by BRC-103 inside the connection.

// PinLen is the length of a pin: SHA-384 in lower-case hex.
const PinLen = 2 * sha512.Size384

// MaxPins is how many pins a client holds: the current key, and the next
// one during a rotation.
const MaxPins = 2

var (
	// ErrPin is a gate whose key is not one the client pins.
	ErrPin = errors.New("wirewallet: the gate's key is not pinned")
	// ErrTLS is a connection that is not TLS 1.3 over P-384 with AES-GCM.
	ErrTLS = errors.New("wirewallet: the connection is not TLS 1.3, P-384, AES-GCM")
)

// Pin is the pin of a certificate's key: SHA-384 of its
// SubjectPublicKeyInfo, in lower-case hex.
func Pin(cert *x509.Certificate) string {
	h := sha512.Sum384(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// checkPin accepts a pin as Pin writes it.
func checkPin(p string) error {
	if len(p) != PinLen || strings.ToLower(p) != p {
		return fmt.Errorf("wirewallet: pin %q: want %d lower-case hex characters", p, PinLen)
	}
	if _, err := hex.DecodeString(p); err != nil {
		return fmt.Errorf("wirewallet: pin %q: %w", p, err)
	}
	return nil
}

// NewGateCertificate makes a gate's key and its self-issued certificate,
// both PEM. The key is ECDSA P-384. The certificate is only the key's
// carrier: a client checks the key's pin and nothing else in it, so it is
// issued for a hundred years and the key's life is set by rotation.
func NewGateCertificate() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "wallet gate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(100, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), nil
}

// LoadGateCertificate reads a gate's certificate and key, refuses a key
// that is not ECDSA P-384, and a key file that is a link, is not this
// user's or that others can read (ReadOwnedFile), and answers the pin
// clients hold for it.
func LoadGateCertificate(certFile, keyFile string) (tls.Certificate, string, error) {
	keyPEM, err := ReadOwnedFile(keyFile, 64<<10, 0o077)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM, err := ReadOwnedFile(certFile, 64<<10, 0o022)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := checkGateKey(c.Leaf); err != nil {
		return tls.Certificate{}, "", err
	}
	return c, Pin(c.Leaf), nil
}

func checkGateKey(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("wirewallet: no certificate")
	}
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P384() {
		return errors.New("wirewallet: the gate's key must be ECDSA P-384")
	}
	return nil
}

// checkState holds a finished handshake to the one profile both ends
// accept: TLS 1.3, key exchange on P-384, an AES-GCM suite. Go chooses the
// TLS 1.3 suite itself (crypto/tls does not let a program configure it) and
// prefers AES-128-GCM where the processor has AES instructions, so both
// AES-GCM suites are accepted and ChaCha20 is refused.
func checkState(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.CurveP384 {
		return ErrTLS
	}
	switch cs.CipherSuite {
	case tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256:
		return nil
	}
	return ErrTLS
}

// ServerTLS is a gate's TLS configuration: its certificate, TLS 1.3 only,
// P-384 key exchange only, and the suite checked after the handshake.
func ServerTLS(cert tls.Certificate) (*tls.Config, error) {
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, err
		}
		cert.Leaf = leaf
	}
	if err := checkGateKey(cert.Leaf); err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
		VerifyConnection: checkState,
	}, nil
}

// ClientTLS is a client's TLS configuration for a gate: the key must be one
// of pins (one, or two during a rotation), and the handshake the profile
// checkState holds. There is no fallback to the system's authorities.
func ClientTLS(pins []string) (*tls.Config, error) {
	if len(pins) == 0 || len(pins) > MaxPins {
		return nil, fmt.Errorf("wirewallet: want one or two pins, got %d", len(pins))
	}
	for _, p := range pins {
		if err := checkPin(p); err != nil {
			return nil, err
		}
	}
	pins = slices.Clone(pins)
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
		// The pin is the whole verification: there is no chain to build,
		// and the name and dates are not what is trusted. crypto/tls
		// documents this pattern: "If InsecureSkipVerify is set,
		// VerifyConnection is still called and can do custom verification"
		// (Config.VerifyConnection; the example Config (VerifyConnection)
		// verifies the leaf itself the same way).
		InsecureSkipVerify: true, //nolint:gosec // verified by VerifyConnection against the pins
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPin
			}
			leaf := cs.PeerCertificates[0]
			if err := checkGateKey(leaf); err != nil {
				return err
			}
			if !slices.Contains(pins, Pin(leaf)) {
				return ErrPin
			}
			return checkState(cs)
		},
	}, nil
}
