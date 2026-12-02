package parser

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParserParseSingleIP(t *testing.T) {
	sampleData := `docs.bugbounty.com. A 185.199.111.153`

	var domain string
	var ip []string
	err := ParseReader(strings.NewReader(sampleData), func(Domain string, IP []string) error {
		domain = Domain
		ip = IP
		return nil
	})
	require.Nil(t, err, "Could not parse sample data")
	require.Equal(t, "docs.bugbounty.com", domain, "Could not get domain")
	require.Equal(t, []string{"185.199.111.153"}, ip, "Could not get ip")
}

func TestParserParseMultipleDomains(t *testing.T) {
	sampleData := `
docs.bugbounty.com. A 185.199.111.153

docs.hackerone.com. A 185.199.111.152`

	var domain []string
	var ip []string
	err := ParseReader(strings.NewReader(sampleData), func(Domain string, IP []string) error {
		domain = append(domain, Domain)
		ip = append(ip, IP[0])
		return nil
	})
	require.Nil(t, err, "Could not parse sample data")
	require.Equal(t, []string{"docs.bugbounty.com", "docs.hackerone.com"}, domain, "Could not get domain")
	require.Equal(t, []string{"185.199.111.153", "185.199.111.152"}, ip, "Could not get ip")
}

func TestParserParseMultipleIPCNAME(t *testing.T) {
	sampleData := `
docs.hackerone.com. CNAME hacker0x01.github.io.
hacker0x01.github.io. A 185.199.111.153
hacker0x01.github.io. A 185.199.108.153
hacker0x01.github.io. A 185.199.109.153
hacker0x01.github.io. A 185.199.110.153`

	var domain string
	var ip []string
	err := ParseReader(strings.NewReader(sampleData), func(Domain string, IP []string) error {
		domain = Domain
		ip = IP
		return nil
	})
	require.Nil(t, err, "Could not parse sample data")
	require.Equal(t, "docs.hackerone.com", domain, "Could not get domain")
	require.Equal(t, []string{"185.199.111.153", "185.199.108.153", "185.199.109.153", "185.199.110.153"}, ip, "Could not get ip")
}

func TestParserParseMultipleCNAMEIP(t *testing.T) {
	sampleData := `
docs.bugbounty.com. CNAME bugbounty.github.io.
bugbounty.github.io. CNAME bugbounty-local.herokudns.io.
bugbounty-local.herokudns.io. A 185.199.111.153`

	var domain string
	var ip []string
	err := ParseReader(strings.NewReader(sampleData), func(Domain string, IP []string) error {
		domain = Domain
		ip = IP
		return nil
	})
	require.Nil(t, err, "Could not parse sample data")
	require.Equal(t, "docs.bugbounty.com", domain, "Could not get domain")
	require.Equal(t, []string{"185.199.111.153"}, ip, "Could not get ip")
}

func TestParserResetsStateAfterReferral(t *testing.T) {
	for _, separator := range []string{"\n\n", "\n\n\n"} {
		t.Run(strings.ReplaceAll(separator, "\n", "newline"), func(t *testing.T) {
			input := "delegated.example.com. NS ns.example.net.\nns.example.net. A 192.0.2.1" + separator +
				"www.example.com. A 192.0.2.2\n\n" +
				"api.example.com. A 192.0.2.3"
			var domains []string
			var ips [][]string
			err := ParseReader(strings.NewReader(input), func(domain string, addresses []string) error {
				domains = append(domains, domain)
				ips = append(ips, addresses)
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, []string{"www.example.com", "api.example.com"}, domains)
			require.Equal(t, [][]string{{"192.0.2.2"}, {"192.0.2.3"}}, ips)
		})
	}
}
