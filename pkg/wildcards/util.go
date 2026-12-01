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
		if text == "" {
			continue
		}
		// keep entries that already carry a port, e.g. 1.1.1.1:53,
		// otherwise default to port 53
		if _, _, err := net.SplitHostPort(text); err != nil {
			text = net.JoinHostPort(strings.Trim(text, "[]"), "53")
		}
		servers = append(servers, text)
	}
	return servers, nil
}
