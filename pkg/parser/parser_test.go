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

// An NS referral with its glue records is a reply of its own: the replies
// after it must still be reported.
func TestParserResetsStateAfterReferral(t *testing.T) {
	sampleData := `delegated.example.com. NS ns.example.net.
ns.example.net. A 192.0.2.1

www.example.com. A 192.0.2.2

api.example.com. A 192.0.2.3
`
	got := map[string][]string{}
	err := ParseReader(strings.NewReader(sampleData), func(domain string, ip []string) error {
		got[domain] = ip
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, map[string][]string{
		"www.example.com": {"192.0.2.2"},
		"api.example.com": {"192.0.2.3"},
	}, got)
}
