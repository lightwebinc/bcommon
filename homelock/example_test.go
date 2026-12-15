//go:build unix

package homelock_test

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/lightwebinc/bcommon/homelock"
)

// An application locks its home before it reads the coin, and passes on
// the user's word that the home has moved to this host.
func ExampleLock() {
	home, err := os.MkdirTemp("", "home")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = os.RemoveAll(home) }()

	takeLease := false // the application's -take-lease flag
	unlock, err := homelock.Lock(context.Background(), home, homelock.Options{TakeLease: takeLease, Override: "-take-lease"})
	switch {
	case errors.Is(err, homelock.ErrInUse):
		fmt.Println("another command is using the home")
		return
	case errors.Is(err, homelock.ErrLeased):
		fmt.Println(err) // names the other host and -take-lease
		return
	case err != nil:
		fmt.Println(err)
		return
	}
	defer unlock()

	_, err = homelock.Lock(context.Background(), home, homelock.Options{})
	fmt.Println("a second lock while the first is held:", errors.Is(err, homelock.ErrInUse))
	// Output:
	// a second lock while the first is held: true
}
