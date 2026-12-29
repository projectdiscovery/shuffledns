package wildcards

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestStoreLoadFromFileIgnoresBlankLinesAndWhitespace(t *testing.T) {
	p := writeResolvers(t, "1.2.3.4\r\n\r\n  5.6.7.8  \n\n# note\n")
	s := NewStore()
	if err := s.LoadFromFile(p); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"1.2.3.4", "5.6.7.8"} {
		if !s.Has(ip) {
			t.Errorf("wildcard %q missing", ip)
		}
	}
	for _, bad := range []string{"", "1.2.3.4\r", "# note"} {
		if s.Has(bad) {
			t.Errorf("unexpected wildcard %q", bad)
		}
	}
}

func TestStoreLoadFromFileReportsReadError(t *testing.T) {
	p := writeResolvers(t, "1.2.3.4\n"+strings.Repeat("a", 1<<20)+"\n")
	if err := NewStore().LoadFromFile(p); err == nil {
		t.Fatal("expected an error for an unreadable line")
	}
}

// An empty wildcard list is a result, not a failure: the file is written empty.
func TestStoreSaveToFileWritesEmptyList(t *testing.T) {
	file := filepath.Join(t.TempDir(), "wildcards.txt")
	if err := NewStore().SaveToFile(file); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("could not read the written file: %s", err)
	}
	if len(data) != 0 {
		t.Fatalf("expected an empty file, got %q", data)
	}
}

// A list that cannot be written is an error carrying the cause, so the caller
// can report it instead of exiting 0 with no file.
func TestStoreSaveToFileReportsCreateError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "missing", "wildcards.txt")
	err := NewStore().SaveToFile(file)
	if err == nil {
		t.Fatal("expected an error for a path that cannot be created")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected the cause to be kept, got %v", err)
	}
}

func TestStoreSaveToFileWritesOnePerLine(t *testing.T) {
	s := NewStore()
	for _, ip := range []string{"1.2.3.4", "5.6.7.8"} {
		if err := s.Set(ip); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "wildcards.txt")
	if err := s.SaveToFile(file); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(data))
	sort.Strings(lines)
	if strings.Join(lines, ",") != "1.2.3.4,5.6.7.8" {
		t.Fatalf("unexpected file content: %q", data)
	}
}
