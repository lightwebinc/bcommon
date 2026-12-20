package wirewallet

import (
	"net/http"
	"time"
)

// MaxIdleConnsPerHost is how many idle connections a wallet client keeps to
// its wallet. The standard library keeps two, so an application with more
// calls in flight than that opens a new connection for most of them.
const MaxIdleConnsPerHost = 64

// NewTransport is the HTTP transport a wallet client uses: the default
// one's settings, with MaxIdleConnsPerHost idle connections kept.
func NewTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 2 * MaxIdleConnsPerHost
	t.MaxIdleConnsPerHost = MaxIdleConnsPerHost
	t.IdleConnTimeout = 90 * time.Second
	return t
}
