package wildcards

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadResolversFromFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers.txt")
	require.Nil(t, os.WriteFile(file, []byte("8.8.8.8\n\n127.0.0.1:5353\n2001:4860:4860::8888\n[2001:4860:4860::8844]:53\n"), 0o600))

	servers, err := LoadResolversFromFile(file)
	require.Nil(t, err)
	require.Equal(t, []string{"8.8.8.8:53", "127.0.0.1:5353", "[2001:4860:4860::8888]:53", "[2001:4860:4860::8844]:53"}, servers)
}

func writeResolvers(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resolvers.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadResolversFromFileKeepsExistingPort(t *testing.T) {
	p := writeResolvers(t, "8.8.8.8\n1.1.1.1:5353\n[2001:4860:4860::8888]:5353\n2001:4860:4860::8888\n")
	got, err := LoadResolversFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"8.8.8.8:53", "1.1.1.1:5353", "[2001:4860:4860::8888]:5353", "[2001:4860:4860::8888]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLoadResolversFromFileTrimsAndSkipsComments(t *testing.T) {
	p := writeResolvers(t, "  8.8.8.8  \r\n\r\n# cloudflare\r\n1.1.1.1\r\n   \n")
	got, err := LoadResolversFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"8.8.8.8:53", "1.1.1.1:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLoadResolversFromFileReportsReadError(t *testing.T) {
	// a line longer than the scanner buffer must surface as an error rather
	// than silently truncating the resolver list
	p := writeResolvers(t, "8.8.8.8\n"+strings.Repeat("a", 1<<20)+"\n1.1.1.1\n")
	if _, err := LoadResolversFromFile(p); err == nil {
		t.Fatal("expected an error for an unreadable line")
	}
}
