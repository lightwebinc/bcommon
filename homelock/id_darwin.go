package homelock

import "syscall"

// machineID is the host's hardware UUID.
func machineID() string {
	s, _ := syscall.Sysctl("kern.uuid")
	return s
}

// bootID is the time the kernel started, which no two boots share. It is
// read as the bytes the kernel answers and only ever hashed. The kernel moves
// it when the clock is stepped; the lease is then written again, which
// refuses nobody.
func bootID() string {
	s, _ := syscall.Sysctl("kern.boottime")
	return s
}
