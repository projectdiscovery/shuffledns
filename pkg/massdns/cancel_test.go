package massdns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// endlessReader yields the same line forever, like a stdin pipe whose producer
// keeps writing.
type endlessReader struct{ line []byte }

func (e endlessReader) Read(p []byte) (int, error) {
	n := 0
	for n+len(e.line) <= len(p) {
		n += copy(p[n:], e.line)
	}
	return n, nil
}

func requireReturnsCancelled(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected a context.Canceled error, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run kept reading its input after the context was cancelled")
	}
}

// A cancelled run must stop reading its input: an interrupt used to kill only
// the massdns child while the run read the rest of the input.
func TestCancelledSubdomainsStreamingStopsReadingInput(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))
	instance.options.OutputFile = filepath.Join(t.TempDir(), "out.txt")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() {
		done <- instance.ProcessSubdomainsStreaming(ctx, endlessReader{line: []byte("www.example.com\n")})
	}()
	requireReturnsCancelled(t, done)

	if _, err := os.Stat(instance.options.OutputFile); !os.IsNotExist(err) {
		t.Fatalf("a cancelled run wrote output: %v", err)
	}
}

func TestCancelledDomainStreamingStopsReadingWordlist(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))
	instance.options.OutputFile = filepath.Join(t.TempDir(), "out.txt")

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("could not create pipe: %s", err)
	}
	defer func() { _ = pr.Close() }()
	go func() {
		defer func() { _ = pw.Close() }()
		for {
			if _, err := pw.Write([]byte("www\n")); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- instance.ProcessDomainStreaming(ctx, pr) }()
	requireReturnsCancelled(t, done)

	if _, err := os.Stat(instance.options.OutputFile); !os.IsNotExist(err) {
		t.Fatalf("a cancelled run wrote output: %v", err)
	}
}

// Filter mode runs no massdns, so an interrupt reached nothing at all.
func TestCancelledRunOnExistingOutputStops(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))
	instance.options.OutputFile = filepath.Join(t.TempDir(), "out.txt")
	raw := filepath.Join(t.TempDir(), "massdns.txt")
	if err := os.WriteFile(raw, []byte("www.example.com. A 192.0.2.1\n\n"), 0o600); err != nil {
		t.Fatalf("could not write massdns output: %s", err)
	}
	instance.options.MassdnsRaw = raw

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- instance.Run(ctx) }()
	requireReturnsCancelled(t, done)

	if _, err := os.Stat(instance.options.OutputFile); !os.IsNotExist(err) {
		t.Fatalf("a cancelled run wrote output: %v", err)
	}
}
