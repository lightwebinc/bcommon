//go:build bdk && cgo && !ios && !android && (darwin || linux) && (amd64 || arm64)

package sigbackend

import "github.com/bsv-blockchain/go-sdk/transaction/bdk"

const nativeAvailable = true

// installNative routes go-sdk's signer and both verification hooks through
// GoBDK's libsecp256k1.
func installNative() { bdk.InstallSignatureBackend() }
