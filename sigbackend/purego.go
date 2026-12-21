//go:build !(bdk && cgo && !ios && !android && (darwin || linux) && (amd64 || arm64))

package sigbackend

// The pure-Go build: this binary carries no native backend.
const nativeAvailable = false

func installNative() {}
