package runner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/goflags"
)

// A run whose massdns child never finishes used to be uninterruptible: the CLI
// passed context.Background() all the way down, so Ctrl-C or a supervisor's
// SIGTERM ended shuffledns and left the child running with no parent.
//
// The fake massdns writes its own pid and then blocks, so the test can tell
// whether cancelling the run killed it.
func TestCancellingTheRunKillsTheMassdnsChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake massdns is a shell script")
	}

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	script := filepath.Join(dir, "massdns")
	content := "#!/bin/sh\n" +
		"echo $$ > " + pidFile + "\n" +
		"sleep 60\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("could not write fake massdns: %s", err)
	}

	wordlist := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(wordlist, []byte("www\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}

	r := &Runner{
		tempDir: t.TempDir(),
		options: &Options{
			Domains:         goflags.StringSlice{"example.com"},
			MassdnsPath:     script,
			Wordlist:        wordlist,
			Output:          filepath.Join(dir, "output.txt"),
			Retries:         1,
			Threads:         1,
			WildcardThreads: 1,
			BatchSize:       1,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- r.RunEnumerationWithContext(ctx) }()

	// wait for the child to exist
	var pid int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidFile)
		if err == nil && len(data) > 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n > 0 {
				pid = n
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatalf("the fake massdns never started")
	}

	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("the run reported success after its context was cancelled")
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("the run did not return after the context was cancelled")
	}

	// the child must be gone: signal 0 reports whether the pid still exists
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("massdns (pid %d) is still running after the run was cancelled", pid)
}
