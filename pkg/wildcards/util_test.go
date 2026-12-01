package wildcards

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadResolversFromFilePorts(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "resolvers.txt")
	content := "1.1.1.1\n8.8.8.8:53\n9.9.9.9:5353\n2001:4860:4860::8888\n[2001:4860:4860::8844]:53\n\n"
	if err := os.WriteFile(file, []byte(content), 0644); err != nil {
		t.Fatalf("could not write resolvers file: %v", err)
	}

	servers, err := LoadResolversFromFile(file)
	if err != nil {
		t.Fatalf("could not load resolvers: %v", err)
	}

	expected := []string{
		"1.1.1.1:53",
		"8.8.8.8:53",
		"9.9.9.9:5353",
		"[2001:4860:4860::8888]:53",
		"[2001:4860:4860::8844]:53",
	}
	if len(servers) != len(expected) {
		t.Fatalf("expected %d resolvers, got %d: %v", len(expected), len(servers), servers)
	}
	for i, server := range servers {
		if server != expected[i] {
			t.Errorf("resolver %d: expected %s, got %s", i, expected[i], server)
		}
	}
}
