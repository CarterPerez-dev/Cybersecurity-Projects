/*
©AngelaMos | 2026
records.go

Builds the DNS records that the resolver answers with

Every address is IPv4. A question for IPv6 gets neither an address nor an error,
because the name does exist. The hops of a CNAME chain or cycle have names under
.invalid, which is reserved (RFC 2606). With a real domain there, a target could
end up at the server of a stranger.

Connects to:
  resolver.go - answers with these records
  trap.go - has the address and the lifetime, and calls validAddress()
*/

package dnsrv

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/miekg/dns"
)

const (
	chainLabel = "hop"
	loopLabel  = "cycle"

	chainExit = "khaos-elsewhere.invalid."

	errRecord = "build a %s record for %s: %w"
)

var ErrNoRecord = errors.New(
	"this fault does not synthesize an answer for that query type",
)

func addressAnswer(question dns.Question, trap Trap) ([]dns.RR, error) {
	if question.Qtype != dns.TypeA {
		return nil, nil
	}

	return newRR(dns.TypeA, question.Name, trap.ttl(), trap.address())
}

func chainAnswer(question dns.Question, trap Trap) ([]dns.RR, error) {
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return nil, nil
	}

	ttl := trap.ttl()
	name := dns.CanonicalName(question.Name)

	records := make([]dns.RR, 0, chainHops)

	for hop := 1; hop <= chainHops; hop++ {
		next := fmt.Sprintf("%s%d.%s", chainLabel, hop, chainExit)
		rr, err := newRR(dns.TypeCNAME, name, ttl, next)
		if err != nil {
			return nil, err
		}
		records = append(records, rr...)
		name = next
	}

	final, err := addressAnswer(dns.Question{
		Name:  name,
		Qtype: question.Qtype,
	}, trap)
	if err != nil {
		return nil, err
	}

	return append(records, final...), nil
}

func loopAnswer(question dns.Question, trap Trap) ([]dns.RR, error) {
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return nil, nil
	}

	ttl := trap.ttl()
	asked := dns.CanonicalName(question.Name)
	first := fmt.Sprintf("%s1.%s", loopLabel, chainExit)
	second := fmt.Sprintf("%s2.%s", loopLabel, chainExit)

	hops := [][2]string{
		{asked, first},
		{first, second},
		{second, first},
	}

	records := make([]dns.RR, 0, len(hops))
	for _, hop := range hops {
		rr, err := newRR(dns.TypeCNAME, hop[0], ttl, hop[1])
		if err != nil {
			return nil, err
		}
		records = append(records, rr...)
	}

	return records, nil
}

func rettl(msg *dns.Msg, ttl uint32) *dns.Msg {
	if msg == nil {
		return nil
	}

	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			rr.Header().Ttl = ttl
		}
	}

	return msg
}

func validAddress(address string) error {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return fmt.Errorf(errBadAddress, ErrBadAddress, address)
	}

	if !parsed.Is4() {
		return fmt.Errorf(errNotV4, ErrBadAddress, address)
	}

	return nil
}

func newRR(
	rrtype uint16,
	name string,
	ttl uint32,
	value string,
) ([]dns.RR, error) {
	text := fmt.Sprintf(
		"%s %d IN %s %s",
		dns.Fqdn(name),
		ttl,
		dns.TypeToString[rrtype],
		dns.Fqdn(value),
	)

	if rrtype == dns.TypeA {
		text = fmt.Sprintf(
			"%s %d IN %s %s",
			dns.Fqdn(name),
			ttl,
			dns.TypeToString[rrtype],
			value,
		)
	}

	rr, err := dns.NewRR(text)
	if err != nil {
		return nil, fmt.Errorf(
			errRecord,
			dns.TypeToString[rrtype],
			name,
			err,
		)
	}

	return []dns.RR{rr}, nil
}
