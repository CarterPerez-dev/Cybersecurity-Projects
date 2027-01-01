/*
©AngelaMos | 2026
ioc.go

Indicator of Compromise extraction from honeypot events

Turns events into actionable IOCs: the source address, URLs from shell
commands, queries, and web requests, the domains of those URLs, and the
user agents of attack tools. Each IOC is tagged with its source context
and assigned a confidence score. For an address the score depends on the
kind of event, and for the others only on the type of the IOC.

URLs come from text the attacker wrote. In a command they end where a
shell would end the word. An & does that, too, unless the URL is in
quotes. In a web request it only separates two parameters of the URL.
Hosts that only the sensor itself can reach are left out. One event
yields a limited number of URLs, and none that is too long for the
unique index of the iocs table.
*/

package intel

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	maxURLs = 16

	formEncoding  = "application/x-www-form-urlencoded"
	urlCharacters = `\w.~:/?#\[\]@!*+,=%-`
)

var (
	commandURL = regexp.MustCompile(
		`(?i)"https?://[&` + urlCharacters + `]+"` +
			`|'https?://[&` + urlCharacters + `]+'` +
			`|https?://[` + urlCharacters + `]+`,
	)
	requestURL = regexp.MustCompile(
		`(?i)https?://[` + urlCharacters + `]+` +
			`(?:&[` + urlCharacters + `]+)*`,
	)
	domainPattern = regexp.MustCompile(
		`^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*[a-z0-9]$`,
	)
)

type Extractor struct{}

func NewExtractor() *Extractor {
	return &Extractor{}
}

func (e *Extractor) Extract(
	ev *types.Event,
) []*types.IOC {
	iocs := extractSourceIP(ev)

	var data map[string]any
	if json.Unmarshal(ev.ServiceData, &data) != nil {
		return iocs
	}

	iocs = append(iocs, extractURLs(data, ev)...)
	return append(iocs, extractUserAgent(data, ev)...)
}

func (e *Extractor) ToolFamily(ev *types.Event) string {
	var client struct {
		SSHVersion string `json:"client_version"`
		UserAgent  string `json:"user_agent"`
	}
	if json.Unmarshal(ev.ServiceData, &client) != nil {
		return ""
	}

	if client.UserAgent != "" {
		return ClassifyHTTPClient(client.UserAgent)
	}
	return ClassifySSHClient(client.SSHVersion)
}

func newIOC(
	ev *types.Event,
	kind types.IOCType,
	value string,
	confidence int,
	tags ...string,
) *types.IOC {
	return &types.IOC{
		Type:       kind,
		Value:      value,
		FirstSeen:  ev.Timestamp,
		LastSeen:   ev.Timestamp,
		SightCount: 1,
		Confidence: confidence,
		Source:     "honeypot:" + ev.ServiceType.String(),
		Tags:       tags,
	}
}

func extractSourceIP(ev *types.Event) []*types.IOC {
	ip := net.ParseIP(ev.SourceIP)
	if !isPublic(ip) {
		return nil
	}

	kind := types.IOCIPv4
	if ip.To4() == nil {
		kind = types.IOCIPv6
	}
	return []*types.IOC{newIOC(
		ev, kind, ev.SourceIP, confidenceForEvent(ev), eventTags(ev)...,
	)}
}

func isPublic(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func extractURLs(
	data map[string]any, ev *types.Event,
) []*types.IOC {
	var iocs []*types.IOC
	seen := make(map[string]bool)
	urls := 0

	pattern := commandURL
	if ev.ServiceType == types.ServiceHTTP {
		pattern = requestURL
	}

	for _, text := range capturedTexts(data, ev) {
		for _, match := range pattern.FindAllString(text, -1) {
			address, domain, ok := publicURL(strings.Trim(match, `"'`))
			if !ok || seen[address] {
				continue
			}
			if urls == maxURLs {
				return iocs
			}

			urls++
			seen[address] = true
			iocs = append(iocs, newIOC(
				ev, types.IOCURL, address, 80, "extracted-url",
			))
			if domain != "" && !seen[domain] {
				seen[domain] = true
				iocs = append(iocs, newIOC(
					ev, types.IOCDomain, domain, 70, "extracted-domain",
				))
			}
		}
	}

	return iocs
}

func capturedTexts(
	data map[string]any, ev *types.Event,
) []string {
	var texts []string
	for _, field := range []string{
		"command", "raw", "query", "body", "path",
	} {
		text, _ := data[field].(string)
		if isURLEncoded(field, data, ev) {
			if decoded, err := url.QueryUnescape(text); err == nil {
				text = decoded
			}
		}
		texts = append(texts, text)
	}
	return texts
}

func isURLEncoded(
	field string, data map[string]any, ev *types.Event,
) bool {
	if ev.ServiceType != types.ServiceHTTP {
		return false
	}

	headers, _ := data["headers"].(map[string]any)
	contentType, _ := headers["Content-Type"].(string)
	return field == "query" ||
		field == "body" && strings.HasPrefix(contentType, formEncoding)
}

func publicURL(match string) (address, domain string, ok bool) {
	address = strings.TrimRight(match, ".,:!?")

	parsed, err := url.Parse(address)
	if err != nil || len(address) > config.DefaultMaxIndexedSize {
		return "", "", false
	}

	host := strings.ToLower(parsed.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		return address, "", isPublic(ip)
	}
	return address, host, domainPattern.MatchString(host)
}

func extractUserAgent(
	data map[string]any, ev *types.Event,
) []*types.IOC {
	ua, _ := data["user_agent"].(string)
	family := ClassifyHTTPClient(ua)
	if !IsKnownAttackTool(family) ||
		len(ua) > config.DefaultMaxIndexedSize {
		return nil
	}

	return []*types.IOC{newIOC(
		ev, types.IOCUserAgent, ua, 90, "attack-tool", "tool:"+family,
	)}
}

func confidenceForEvent(ev *types.Event) int {
	switch ev.EventType {
	case types.EventExploit:
		return 95
	case types.EventCommand:
		return 85
	case types.EventLoginSuccess, types.EventLoginFailed:
		return 80
	case types.EventScan:
		return 70
	case types.EventConnect:
		return 50
	default:
		return 60
	}
}

func eventTags(ev *types.Event) []string {
	tags := []string{
		"service:" + ev.ServiceType.String(),
	}
	if ev.EventType == types.EventExploit {
		tags = append(tags, "exploit-attempt")
	}
	return tags
}

func FilterIPs(
	iocs []*types.IOC,
) []*types.IOC {
	var ips []*types.IOC
	for _, ioc := range iocs {
		if ioc.Type == types.IOCIPv4 ||
			ioc.Type == types.IOCIPv6 {
			ips = append(ips, ioc)
		}
	}
	return ips
}

func FilterByMinConfidence(
	iocs []*types.IOC, minConf int,
) []*types.IOC {
	var filtered []*types.IOC
	for _, ioc := range iocs {
		if ioc.Confidence >= minConf {
			filtered = append(filtered, ioc)
		}
	}
	return filtered
}

func FilterByAge(
	iocs []*types.IOC, maxAge time.Duration,
) []*types.IOC {
	cutoff := time.Now().UTC().Add(-maxAge)
	var filtered []*types.IOC
	for _, ioc := range iocs {
		if ioc.LastSeen.After(cutoff) {
			filtered = append(filtered, ioc)
		}
	}
	return filtered
}

func HasTag(ioc *types.IOC, tag string) bool {
	for _, t := range ioc.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}
