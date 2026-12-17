package mint

import "testing"

// PoolFees pays the rate on the size and nothing more, keeps change of 15
// or more, and never pays above the network rate.
func TestPoolFees(t *testing.T) {
	for _, c := range []struct {
		size int
		want uint64
	}{{0, 1}, {1, 1}, {191, 20}, {226, 23}, {1000, 100}} {
		got, err := PoolFees.For(c.size)
		if err != nil || got != c.want {
			t.Errorf("%d bytes: %d (%v), want %d", c.size, got, err, c.want)
		}
	}
	if PoolFees.dust() != 15 {
		t.Errorf("dust %d, want 15", PoolFees.dust())
	}
	fast := PoolFees
	fast.Rate = Rate{Sats: 500, Bytes: 1000}
	if got, _ := fast.For(1000); got != 100 {
		t.Errorf("a rate above the network's paid %d for 1000 bytes, want the 1x cap of 100", got)
	}
}
