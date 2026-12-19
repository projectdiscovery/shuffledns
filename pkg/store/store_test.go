package store

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStoreResolvers(t *testing.T) {
	s, err := New("")
	require.Nil(t, err)
	defer s.Close()

	require.Nil(t, s.Append("1.2.3.4", "a.example.com", "b.example.com"))
	s.AppendResolvers("a.example.com", "8.8.8.8", "")
	s.AppendResolvers("a.example.com", "1.1.1.1", "8.8.8.8")
	s.AppendResolvers("b.example.com", "")

	require.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, s.GetResolvers("a.example.com"))
	require.Nil(t, s.GetResolvers("b.example.com"))
	require.Nil(t, s.GetResolvers("missing.example.com"))

	// resolver records stay separate from the ip -> hostnames index
	var ips []string
	s.Iterate(func(ip string, hostnames []string, counter int) {
		ips = append(ips, ip)
		require.Equal(t, 2, counter)
	})
	require.Equal(t, []string{"1.2.3.4"}, ips)
}

func TestStoreDeleteDropsResolvers(t *testing.T) {
	s, err := New("")
	require.Nil(t, err)
	defer s.Close()

	require.NoError(t, s.Append("1.2.3.4", "a.example.com", "shared.example.com"))
	require.NoError(t, s.Append("5.6.7.8", "shared.example.com"))
	s.AppendResolvers("a.example.com", "8.8.8.8")
	s.AppendResolvers("shared.example.com", "1.1.1.1")

	require.NoError(t, s.Delete("1.2.3.4"))
	require.Nil(t, s.GetResolvers("a.example.com"))
	require.Equal(t, []string{"1.1.1.1"}, s.GetResolvers("shared.example.com"))

	require.NoError(t, s.Delete("5.6.7.8"))
	require.Nil(t, s.GetResolvers("shared.example.com"))
}

// A write to a closed store must fail with an error, not panic on the nil
// maps, so callers can report it.
func TestStoreWritesAfterCloseFail(t *testing.T) {
	s, err := New("")
	require.Nil(t, err)
	s.Close()

	require.ErrorIs(t, s.Append("1.2.3.4", "a.example.com"), ErrClosed)
	require.ErrorIs(t, s.Delete("1.2.3.4"), ErrClosed)
	require.NotPanics(t, func() { s.AppendResolvers("a.example.com", "8.8.8.8") })
}
