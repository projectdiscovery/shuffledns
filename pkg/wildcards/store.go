package wildcards

import (
	"bufio"
	"os"
	"strings"

	mapsutil "github.com/projectdiscovery/utils/maps"
)

type Store struct {
	wildcards *mapsutil.SyncLockMap[string, struct{}]
}

func NewStore() *Store {
	m := mapsutil.NewSyncLockMap[string, struct{}]()
	return &Store{wildcards: m}
}

func (s *Store) Set(wildcard string) error {
	return s.wildcards.Set(wildcard, struct{}{})
}

func (s *Store) Has(wildcard string) bool {
	return s.wildcards.Has(wildcard)
}

func (s *Store) Delete(wildcard string) {
	s.wildcards.Delete(wildcard)
}

func (s *Store) Clear() {
	s.wildcards.Clear()
}

func (s *Store) Iterate(f func(wildcard string) error) error {
	return s.wildcards.Iterate(func(k string, v struct{}) error {
		return f(k)
	})
}

func (s *Store) IsEmpty() bool {
	return s.wildcards.IsEmpty()
}

// SaveToFile writes the wildcard addresses to file, one per line. An empty store
// writes an empty file: finding no wildcards is a result, and the file existing
// with nothing in it says so, while a file that could not be written is an error.
func (s *Store) SaveToFile(file string) (retErr error) {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()

	bw := bufio.NewWriter(f)
	if err := s.Iterate(func(k string) error {
		_, err := bw.WriteString(k + "\n")
		return err
	}); err != nil {
		return err
	}

	return bw.Flush()
}

func (s *Store) LoadFromFile(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
	}()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		item := strings.TrimSpace(scanner.Text())
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}
		if err := s.wildcards.Set(item, struct{}{}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
