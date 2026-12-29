//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary act as the shuffledns command: the test below
// starts it again with SHUFFLEDNS_TEST_MAIN set.
func TestMain(m *testing.M) {
	if os.Getenv("SHUFFLEDNS_TEST_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// One SIGTERM must end the process within the grace time even though the run
// is blocked reading an idle stdin pipe, and the massdns it spawned must be gone.
func TestSignalEndsRunBlockedOnIdleStdin(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	script := filepath.Join(dir, "massdns")
	content := "#!/bin/sh\necho $$ > " + pidFile + "\nsleep 60\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	resolvers := filepath.Join(dir, "resolvers.txt")
	if err := os.WriteFile(resolvers, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-mode", "resolve", "-d", "example.com",
		"-r", resolvers, "-m", script, "-batch-size", "1", "-duc",
		"-o", filepath.Join(dir, "out.txt"))
	cmd.Env = append(os.Environ(), "SHUFFLEDNS_TEST_MAIN=1", "HOME="+dir, "XDG_CONFIG_HOME="+dir)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	stdin, err := cmd.StdinPipe() // stays open and idle after one line
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill() }()

	if _, err := stdin.Write([]byte("a.example.com\nb.example.com\nc.example.com\n")); err != nil {
		t.Fatal(err)
	}

	var pid int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && pid == 0; time.Sleep(20 * time.Millisecond) {
		if data, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
	}
	if pid == 0 {
		t.Fatal("the fake massdns never started")
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		_ = err // the run was interrupted, so it exits non-zero
	case <-time.After(shutdownGrace + 5*time.Second):
		t.Fatal("one SIGTERM did not end the process in time")
	}

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if syscall.Kill(pid, 0) != nil {
			return
		}
	}
	t.Fatalf("massdns (pid %d) is still running after the process ended", pid)
}
