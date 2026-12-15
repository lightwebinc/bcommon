//go:build unix && !linux && !darwin && !freebsd

package homelock

// machineID and bootID are empty on a system this package reads no
// identifier from: its leases tell hosts apart by name alone.
func machineID() string { return "" }

func bootID() string { return "" }
