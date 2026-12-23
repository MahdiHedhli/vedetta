package capstats

import (
	"errors"
	"sync"
	"testing"
)

type fakeSource struct {
	kernel, iface uint32
	err           error
}

func (s *fakeSource) Dropped() (uint32, uint32, error) { return s.kernel, s.iface, s.err }

func TestTotalsStayMonotonicAcrossHandles(t *testing.T) {
	var loss Loss
	if got := loss.Totals(); got != (Totals{}) {
		t.Fatalf("no handle: %+v", got)
	}
	first := &fakeSource{kernel: 10, iface: 1}
	loss.Attach(first)
	expect := func(step string, want Totals) {
		t.Helper()
		for range 2 { // reading twice must not count twice
			if got := loss.Totals(); got != want {
				t.Fatalf("%s: %+v, want %+v", step, got, want)
			}
		}
	}
	expect("first handle", Totals{true, 10, 1})
	first.kernel = 15
	loss.Detach() // the final reading is folded in
	expect("between handles", Totals{true, 15, 1})
	second := &fakeSource{kernel: 2}
	loss.Attach(second)
	expect("second handle restarts at zero", Totals{true, 17, 1})
	loss.Attach(&fakeSource{kernel: 1}) // replaced without Detach
	expect("third handle", Totals{true, 18, 1})
}

func TestTotalsHandleWrapResetAndErrors(t *testing.T) {
	var loss Loss
	source := &fakeSource{err: errors.New("unsupported")}
	loss.Attach(source)
	if got := loss.Totals(); got.Supported {
		t.Fatalf("a handle without counters is not measurable: %+v", got)
	}
	steps := []struct {
		raw  uint32
		want uint64
	}{
		{1 << 30, 1 << 30}, {3 << 30, 1 << 30}, // implausible jump is a reset, not loss
		{0xfffffff0, 1<<30 + 0x3ffffff0}, {0x10, 1<<30 + 0x3ffffff0 + 0x20}, // wrap
		{0x5, 1<<30 + 0x3ffffff0 + 0x20}, {0x7, 1<<30 + 0x3ffffff0 + 0x22}, // backwards, then forwards
	}
	source.err = nil
	for _, step := range steps {
		source.kernel = step.raw
		if got := loss.Totals().Kernel; got != step.want {
			t.Fatalf("raw %#x: total %#x, want %#x", step.raw, got, step.want)
		}
	}
	source.err = errors.New("transient")
	if got := loss.Totals(); !got.Supported || got.Kernel != steps[len(steps)-1].want {
		t.Fatalf("totals changed on a failed reading: %+v", got)
	}
}

// Closing a handle while its counters are being read would be a use after free, so
// Detach must exclude readers. The race detector checks the unsynchronized fake.
func TestDetachExcludesConcurrentReaders(t *testing.T) {
	var loss Loss
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			var last uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				if total := loss.Totals().Kernel; total < last {
					t.Errorf("total went from %d to %d", last, total)
					return
				} else {
					last = total
				}
			}
		}()
	}
	for range 200 {
		source := &fakeSource{kernel: 3}
		loss.Attach(source)
		loss.Detach()
		source.kernel, source.err = 1000, errors.New("closed")
	}
	close(stop)
	readers.Wait()
	if got := loss.Totals().Kernel; got != 600 {
		t.Fatalf("total = %d, want 600", got)
	}
}
