package homelock

import (
	"bytes"
	"os"
)

// machineID is the host's machine identifier: /etc/machine-id, or D-Bus's
// copy where there is no systemd. An empty file is no identifier.
func machineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(b)) > 0 {
			return string(b)
		}
	}
	return ""
}

// bootID is the kernel's identifier of this boot, new at every start.
func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return string(b)
}
