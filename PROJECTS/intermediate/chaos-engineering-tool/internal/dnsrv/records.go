// ©AngelaMos | 2026
// records.go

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

	// chainExit is the zone the chain ends OUTSIDE. `.invalid` is reserved by
	// RFC 2606 and can never resolve publicly.
	chainExit = "khaos-elsewhere.invalid."

	errRecord = "build a %s record for %s: %w"
)

// ErrNoRecord means the question asked for a type these faults do not
// synthesize, so it should be forwarded rather than answered with an invention.
var ErrNoRecord = errors.New(
	"this fault does not synthesize an answer for that query type",
)

// addressAnswer answers for the IPv4 address every zone entry and every trap
// has. An empty NOERROR is the honest answer about another family: the name
// exists and has no address of that kind.
func addressAnswer(question dns.Question, trap Trap) ([]dns.RR, error) {
	if question.Qtype != dns.TypeA {
		return nil, nil
	}

	return newRR(dns.TypeA, question.Name, trap.ttl(), trap.address())
}

// chainAnswer is CNAMEChain: a multi-hop CNAME whose last hop lands in a
// different zone from the one the target asked about. The whole chain is
// returned at once, which is what a real authoritative server does.
func chainAnswer(question dns.Question, trap Trap) ([]dns.RR, error) {
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return nil, nil
	}

	ttl := trap.ttl()
	name := dns.CanonicalName(question.Name)

	records := make([]dns.RR, 0, chainHops)

	// chainHops counts CNAME records, so the bound is inclusive.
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

// loopAnswer is CNAMELoop: two CNAMEs pointing at each other plus the entry
// hop. Serving it does not hang the server; the client's loop handling is what
// is under test.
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

// rettl rewrites every TTL in an answer, including the authority and additional
// sections: a resolver keyed off an SOA's TTL there would otherwise honour a
// lifetime khaos did not set, leaving the fault partially applied.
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

// validAddress is the one check every address passes before khaos serves it. An
// address no A record can hold arms cleanly and then answers with nothing, which
// is an outage that khaos would report as a redirect.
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
