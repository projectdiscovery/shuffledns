package wildcards

import (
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
