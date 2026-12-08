package wildcards

import (
	"bufio"
	"net"
	"os"
	"strings"
)

func LoadResolversFromFile(file string) ([]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()

	var servers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		servers = append(servers, withDefaultPort(text))
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return servers, nil
}

// withDefaultPort adds port 53 to a resolver address that has no port. A bare
// IPv6 address gets brackets first.
func withDefaultPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), "53")
}
