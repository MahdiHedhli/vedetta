package dnscap

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/gopacket/layers"
)

// Every byte handled here is untrusted network input. The limits below are part of
// the sensor-to-Core contract. Anything they cut sets the query's AnswersTruncated flag.
// The flag covers these limits only: record types and SvcParams that are not reported,
// malformed records, and unrelated additional records are omitted without it.
const (
	maxDNSNameBytes     = 253 // presentation length of the longest legal DNS name
	maxDNSAnswers       = 32  // legacy Answers entries
	maxDNSAnswerRecords = 16  // typed AnswerRecords entries
	maxDNSAnswerBytes   = 255 // bytes in one legacy answer or one record's Data
	maxSVCBListItems    = 32  // values kept from one SvcParam; more than Data can hold
)

// Record types that gopacket passes through as undecoded rdata.
const (
	dnsTypeSVCB  layers.DNSType = 64  // RFC 9460
	dnsTypeHTTPS layers.DNSType = 65  // RFC 9460
	dnsTypeCAA   layers.DNSType = 257 // RFC 8659
)

var errMalformedRData = errors.New("malformed DNS rdata")

// wireDNSTypeName prefers gopacket's mnemonic and falls back to the table shared with
// the ETW backend, so both backends give Core the same name for the same type.
func wireDNSTypeName(t layers.DNSType) string {
	if name := t.String(); name != "Unknown" {
		return name
	}
	return dnsTypeName(strconv.Itoa(int(t)))
}

// ---- Printable presentation text -------------------------------------------------

// escapeWire renders wire bytes as printable ASCII. Unprintable bytes, backslashes,
// and any byte in special become RFC 1035 \DDD escapes.
func escapeWire(raw []byte, special string) string {
	var b strings.Builder
	for _, c := range raw {
		if c < 0x20 || c > 0x7e || c == '\\' || strings.IndexByte(special, c) >= 0 {
			b.WriteByte('\\')
			b.WriteByte('0' + c/100)
			b.WriteByte('0' + c/10%10)
			b.WriteByte('0' + c%10)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// recordText builds one record's Data within maxDNSAnswerBytes. Once something does
// not fit, nothing more is written: a cut list must not look like a different list.
type recordText struct {
	b         strings.Builder
	truncated bool
}

// token appends the concatenated parts entirely or not at all, so an address or port
// is never shortened into a different valid value.
func (t *recordText) token(parts ...string) {
	size := t.b.Len()
	for _, part := range parts {
		size += len(part)
	}
	if t.truncated || size > maxDNSAnswerBytes {
		t.truncated = true
		return
	}
	for _, part := range parts {
		t.b.WriteString(part)
	}
}

// text appends as much escaped text as fits without splitting a \DDD escape.
func (t *recordText) text(escaped string) {
	for len(escaped) > 0 && !t.truncated {
		width := 1
		if escaped[0] == '\\' && len(escaped) >= 4 {
			width = 4
		}
		t.token(escaped[:width])
		escaped = escaped[width:]
	}
}

func (t *recordText) name(raw []byte) {
	if len(raw) == 0 {
		t.token(".")
		return
	}
	t.text(escapeWire(raw, " "))
}

// quoted appends opaque bytes as a quoted string. The input is pre-cut because
// escaping can only lengthen it.
func (t *recordText) quoted(raw []byte) {
	if len(raw) > maxDNSAnswerBytes {
		raw = raw[:maxDNSAnswerBytes]
	}
	t.token(`"`)
	t.text(escapeWire(raw, `"`))
	t.token(`"`)
}

// ---- rdata decoders ----------------------------------------------------------------

type svcbData struct {
	Priority uint16
	Target   string // escaped presentation name without trailing dot; "." for the owner itself
	RawName  string // the target's label bytes joined by dots, as in the legacy Answers list
	ALPN     []string
	Port     uint16
	HasPort  bool
	IPv4Hint []netip.Addr
	IPv6Hint []netip.Addr
	// ECH records only that an encrypted ClientHello configuration was present.
	ECH       bool
	Truncated bool // a value list exceeded maxSVCBListItems
}

// decodeUncompressedName reads a name that the record's specification forbids from
// being compressed and returns its escaped text, its raw labels, and its encoded length.
func decodeUncompressedName(data []byte) (escaped, raw string, size int, err error) {
	var name, plain strings.Builder
	for offset := 0; offset < len(data) && offset < 255; {
		size := int(data[offset])
		offset++
		if size == 0 {
			if name.Len() == 0 {
				return ".", "", offset, nil
			}
			return name.String(), plain.String(), offset, nil
		}
		if size > 63 || size > len(data)-offset || offset+size >= 255 {
			return "", "", 0, errMalformedRData
		}
		if name.Len() > 0 {
			name.WriteByte('.')
			plain.WriteByte('.')
		}
		name.WriteString(escapeWire(data[offset:offset+size], " ."))
		plain.Write(data[offset : offset+size])
		offset += size
	}
	return "", "", 0, errMalformedRData
}

// decodeSVCB decodes SVCB/HTTPS rdata. A record is rejected as a whole, as a conforming
// client would, when its framing, its key order, or one of the parameters that RFC 9460
// defines (keys 0-4 and 6) is malformed. ECH and later keys are opaque here.
func decodeSVCB(rdata []byte) (svcbData, error) {
	if len(rdata) < 3 {
		return svcbData{}, errMalformedRData
	}
	target, rawName, size, err := decodeUncompressedName(rdata[2:])
	if err != nil {
		return svcbData{}, err
	}
	out := svcbData{Priority: binary.BigEndian.Uint16(rdata), Target: target, RawName: rawName}
	if out.Priority == 0 {
		return out, nil // AliasMode: parameters carry no meaning and must be ignored
	}
	params := rdata[2+size:]
	var mandatory []byte // listed keys that have not appeared yet
	for previous := -1; len(params) > 0; {
		if len(params) < 4 {
			return svcbData{}, errMalformedRData
		}
		key, length := int(binary.BigEndian.Uint16(params)), int(binary.BigEndian.Uint16(params[2:]))
		params = params[4:]
		if key <= previous || length > len(params) {
			return svcbData{}, errMalformedRData
		}
		value := params[:length]
		previous, params = key, params[length:]
		if len(mandatory) >= 2 && int(binary.BigEndian.Uint16(mandatory)) == key {
			mandatory = mandatory[2:]
		}
		switch key {
		case 0:
			if len(value) == 0 {
				return svcbData{}, errMalformedRData
			}
			mandatory = value
		case 1:
			err = out.decodeALPN(value)
		case 2:
			if len(value) != 0 || len(out.ALPN) == 0 {
				return svcbData{}, errMalformedRData // empty by definition, and only qualifies alpn
			}
		case 3:
			if len(value) != 2 {
				return svcbData{}, errMalformedRData
			}
			out.Port, out.HasPort = binary.BigEndian.Uint16(value), true
		case 4:
			out.IPv4Hint, err = out.decodeHints(value, 4)
		case 5:
			out.ECH = true
		case 6:
			out.IPv6Hint, err = out.decodeHints(value, 16)
		}
		if err != nil {
			return svcbData{}, err
		}
	}
	// Parameters arrive in ascending order, so a list that is unsorted, repeats a key,
	// names itself, or names an absent key cannot have been consumed completely.
	if len(mandatory) != 0 {
		return svcbData{}, errMalformedRData
	}
	return out, nil
}

func (s *svcbData) decodeALPN(value []byte) error {
	if len(value) == 0 {
		return errMalformedRData
	}
	for len(value) > 0 {
		size := int(value[0])
		if size == 0 || size > len(value)-1 {
			return errMalformedRData
		}
		if len(s.ALPN) < maxSVCBListItems {
			s.ALPN = append(s.ALPN, escapeWire(value[1:1+size], " ,"))
		} else {
			s.Truncated = true
		}
		value = value[1+size:]
	}
	return nil
}

func (s *svcbData) decodeHints(value []byte, size int) ([]netip.Addr, error) {
	if len(value) == 0 || len(value)%size != 0 {
		return nil, errMalformedRData
	}
	count := len(value) / size
	if count > maxSVCBListItems {
		count, s.Truncated = maxSVCBListItems, true
	}
	out := make([]netip.Addr, 0, count)
	for i := range count {
		addr, _ := netip.AddrFromSlice(value[i*size : (i+1)*size])
		out = append(out, addr)
	}
	return out, nil
}

func (s svcbData) writeTo(t *recordText) {
	t.token(strconv.Itoa(int(s.Priority)), " ")
	t.text(s.Target)
	list := func(key string, count int, value func(int) string) {
		for i := range count {
			if i == 0 {
				t.token(" ", key, "=", value(i))
			} else {
				t.token(",", value(i))
			}
		}
	}
	list("alpn", len(s.ALPN), func(i int) string { return s.ALPN[i] })
	if s.HasPort {
		t.token(" port=", strconv.Itoa(int(s.Port)))
	}
	list("ipv4hint", len(s.IPv4Hint), func(i int) string { return s.IPv4Hint[i].String() })
	if s.ECH {
		t.token(" ech")
	}
	list("ipv6hint", len(s.IPv6Hint), func(i int) string { return s.IPv6Hint[i].String() })
	t.truncated = t.truncated || s.Truncated
}

type caaData struct {
	Flags uint8
	Tag   string
	Value []byte
}

func decodeCAA(rdata []byte) (caaData, error) {
	if len(rdata) < 2 {
		return caaData{}, errMalformedRData
	}
	size := int(rdata[1])
	if size == 0 || size > len(rdata)-2 {
		return caaData{}, errMalformedRData
	}
	tag := rdata[2 : 2+size]
	for _, c := range tag {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return caaData{}, errMalformedRData
		}
	}
	return caaData{Flags: rdata[0], Tag: string(tag), Value: rdata[2+size:]}, nil
}

// decodeHINFO returns the CPU and OS character strings, which must fill the rdata.
func decodeHINFO(rdata []byte) (cpu, os []byte, err error) {
	next := func() []byte {
		if len(rdata) == 0 || int(rdata[0]) > len(rdata)-1 {
			err = errMalformedRData
			return nil
		}
		value := rdata[1 : 1+int(rdata[0])]
		rdata = rdata[1+len(value):]
		return value
	}
	cpu = next()
	if err == nil {
		os = next()
	}
	if err != nil || len(rdata) != 0 {
		return nil, nil, errMalformedRData
	}
	return cpu, os, nil
}

// ---- Response projection -----------------------------------------------------------

// answerCollector projects a response onto the legacy Answers list and the typed
// AnswerRecords list.
//
// Core uses the first legacy answer as the event's resolved address, and that value
// drives its resolution-history and resolver checks. Service-binding targets and hints
// are not address answers for the queried name: a resolver that overrides only A/AAAA
// for a local name legitimately returns a public hint beside a private address. They
// are therefore appended after ordinary answers, where they are still matched against
// threat intelligence, and never lead the list. A response that carries only service
// bindings reports them through AnswerRecords alone. Additional-section records of a name
// in the answer section (a mail exchanger, SRV target, or name server) follow the same
// rule: the name leads, and its aliases and addresses come after every ordinary answer.
type answerCollector struct {
	answers   []string
	service   []string
	records   []AnswerRecord
	targets   map[string]struct{} // answered names whose additional records are relevant
	truncated bool
}

func collectDNSAnswers(dns *layers.DNS) answerCollector {
	var c answerCollector
	for i := range dns.Answers {
		if c.full() {
			c.truncated = true
			break
		}
		c.add(&dns.Answers[i], false)
	}
	// Additional data is mostly glue for other names. Keep only what completes a name
	// from the answer section.
	if len(c.targets) > 0 {
		for i := range dns.Additionals {
			c.add(&dns.Additionals[i], true)
		}
	}
	if len(c.answers) > 0 {
		for _, value := range c.service {
			if !containsAnswer(c.answers, value) {
				c.addAnswer(value)
			}
		}
	}
	return c
}

func containsAnswer(answers []string, want string) bool {
	for _, answer := range answers {
		if answer == want {
			return true
		}
	}
	return false
}

func (c *answerCollector) full() bool {
	return len(c.answers) >= maxDNSAnswers && len(c.records) >= maxDNSAnswerRecords
}

func ownerKey(raw []byte) string {
	return strings.ToLower(escapeWire(raw, " "))
}

// relate marks a name that the response answers with, so that its additional records are kept.
func (c *answerCollector) relate(owner string) {
	if c.targets == nil {
		c.targets = make(map[string]struct{})
	}
	if len(c.targets) < maxDNSAnswers {
		c.targets[owner] = struct{}{}
	}
}

func (c *answerCollector) add(rr *layers.DNSResourceRecord, additional bool) {
	if additional {
		if _, related := c.targets[ownerKey(rr.Name)]; !related {
			return
		}
	}
	var text recordText
	switch rr.Type {
	case layers.DNSTypeA, layers.DNSTypeAAAA:
		addr, ok := netip.AddrFromSlice(rr.Data)
		if !ok || addr.Is4() != (rr.Type == layers.DNSTypeA) {
			return
		}
		if additional {
			c.addServiceAddress(addr)
		} else if !addr.IsUnspecified() {
			c.addAnswer(addr.Unmap().String())
		}
		text.token(addr.String())
	case dnsTypeSVCB, dnsTypeHTTPS:
		svcb, err := decodeSVCB(rr.Data)
		if err != nil {
			return
		}
		c.addService(rr, svcb)
		svcb.writeTo(&text)
	default:
		if !c.addOther(rr, &text, additional) {
			return
		}
	}
	if len(c.records) >= maxDNSAnswerRecords {
		c.truncated = true
		return
	}
	c.truncated = c.truncated || text.truncated
	c.records = append(c.records, AnswerRecord{Type: wireDNSTypeName(rr.Type), TTL: rr.TTL, Data: text.b.String()})
}

// addOther handles types whose legacy value is at most a name. It reports whether the
// type produces a typed record.
func (c *answerCollector) addOther(rr *layers.DNSResourceRecord, text *recordText, additional bool) bool {
	switch rr.Type {
	case layers.DNSTypeCNAME:
		c.addName(rr.CNAME, additional)
		text.name(rr.CNAME)
	case layers.DNSTypeNS:
		c.addName(rr.NS, additional)
		text.name(rr.NS)
	case layers.DNSTypePTR:
		c.addName(rr.PTR, additional)
		text.name(rr.PTR)
	case layers.DNSTypeMX:
		c.addName(rr.MX.Name, additional)
		text.token(strconv.Itoa(int(rr.MX.Preference)), " ")
		text.name(rr.MX.Name)
	case layers.DNSTypeSRV:
		c.addName(rr.SRV.Name, additional)
		text.token(strconv.Itoa(int(rr.SRV.Priority)), " ", strconv.Itoa(int(rr.SRV.Weight)), " ", strconv.Itoa(int(rr.SRV.Port)), " ")
		text.name(rr.SRV.Name)
	case layers.DNSTypeTXT:
		// TXT content can hold tokens and personal data; only its size leaves the host.
		text.token("length=", strconv.Itoa(len(rr.Data)))
	case layers.DNSTypeHINFO:
		cpu, os, err := decodeHINFO(rr.Data)
		if err != nil {
			return false
		}
		text.quoted(cpu)
		text.token(" ")
		text.quoted(os)
	case dnsTypeCAA:
		caa, err := decodeCAA(rr.Data)
		if err != nil {
			return false
		}
		text.token(strconv.Itoa(int(caa.Flags)), " ")
		text.text(caa.Tag)
		text.token(" ")
		text.quoted(caa.Value)
	default:
		return false
	}
	return true
}

// legacyName is the form the Answers list has always used: the name as captured. Only
// typed records are escaped.
func legacyName(raw string) string {
	return strings.TrimSuffix(strings.TrimSpace(raw), ".")
}

func (c *answerCollector) addName(raw []byte, additional bool) {
	name := legacyName(string(raw))
	if name == "" {
		return
	}
	if len(name) > maxDNSAnswerBytes {
		c.truncated = true // a shortened name would be a different name
		return
	}
	if additional {
		c.addServiceValue(name)
	} else {
		c.addAnswer(name)
	}
	c.relate(ownerKey(raw))
}

func (c *answerCollector) addAnswer(value string) {
	if len(c.answers) >= maxDNSAnswers {
		c.truncated = true
		return
	}
	c.answers = append(c.answers, value)
}

func (c *answerCollector) addServiceAddress(addr netip.Addr) {
	if !addr.IsUnspecified() {
		c.addServiceValue(addr.Unmap().String())
	}
}

func (c *answerCollector) addServiceValue(value string) {
	// Twice the answer cap of distinct values is always enough to overflow, and so
	// flag, the answer list. An overlong target flags its typed record instead.
	if value != "" && len(value) <= maxDNSAnswerBytes && len(c.service) < 2*maxDNSAnswers && !containsAnswer(c.service, value) {
		c.service = append(c.service, value)
	}
}

func (c *answerCollector) addService(rr *layers.DNSResourceRecord, svcb svcbData) {
	owner := strings.ToLower(svcb.Target)
	if svcb.Target == "." {
		owner = ownerKey(rr.Name)
	} else {
		c.addServiceValue(legacyName(svcb.RawName))
	}
	c.relate(owner)
	for _, hints := range [][]netip.Addr{svcb.IPv4Hint, svcb.IPv6Hint} {
		for _, addr := range hints {
			c.addServiceAddress(addr)
		}
	}
}
