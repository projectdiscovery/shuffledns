package massdns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
)

func newChunkTestInstance(t *testing.T, massdnsPath string) *Instance {
	t.Helper()
	resolver, err := wildcards.NewResolver([]string{"example.com"}, 1, []string{"127.0.0.1:53"})
	if err != nil {
		t.Fatalf("could not create wildcard resolver: %s", err)
	}
	return &Instance{
		options: Options{
			Domains:     []string{"example.com"},
			TempDir:     t.TempDir(),
			MassdnsPath: massdnsPath,
			BatchSize:   10,
			Threads:     1,
		},
		wildcardStore:    wildcards.NewStore(),
		wildcardResolver: resolver,
	}
}

func TestProcessDomainStreamingReportsChunkFailure(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))

	wordlist := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wordlist, []byte("www\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}
	file, err := os.Open(wordlist)
	if err != nil {
		t.Fatalf("could not open wordlist: %s", err)
	}
	defer func() { _ = file.Close() }()

	err = instance.ProcessDomainStreaming(context.Background(), file)
	if err == nil {
		t.Fatal("expected an error when massdns cannot be executed")
	}
}

func TestProcessSubdomainsStreamingReportsChunkFailure(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))

	err := instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader("www.example.com\n"))
	if err == nil {
		t.Fatal("expected an error when massdns cannot be executed")
	}
}
