package sniffer

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

const (
	dnsHeaderLen    = 12
	maxPointerJumps = 32
)

type dnsQuestion struct {
	qname  string
	qtype  uint16
	qclass uint16
}

type dnsRecord struct {
	name   string
	rtype  uint16
	rclass uint16
	ttl    uint32
	rdata  string
}

type dnsMessage struct {
	id          uint16
	isResponse  bool
	opcode      uint8
	rcode       uint8
	questions   []dnsQuestion
	answers     []dnsRecord
	authorities []dnsRecord
	additionals []dnsRecord
}

func parseDNSMessage(payload []byte) (dnsMessage, bool) {
	var msg dnsMessage
	if len(payload) < dnsHeaderLen {
		return msg, false
	}

	flags := binary.BigEndian.Uint16(payload[2:4])
	msg.id = binary.BigEndian.Uint16(payload[0:2])
	msg.isResponse = (flags & 0x8000) != 0
	msg.opcode = uint8((flags >> 11) & 0x0F)
	msg.rcode = uint8(flags & 0x0F)

	qdcount := binary.BigEndian.Uint16(payload[4:6])
	ancount := binary.BigEndian.Uint16(payload[6:8])
	nscount := binary.BigEndian.Uint16(payload[8:10])
	arcount := binary.BigEndian.Uint16(payload[10:12])

	offset := dnsHeaderLen
	msg.questions = make([]dnsQuestion, 0, qdcount)
	for i := uint16(0); i < qdcount; i++ {
		qname, next, ok := parseQName(payload, offset)
		if !ok || next+4 > len(payload) {
			return dnsMessage{}, false
		}
		msg.questions = append(msg.questions, dnsQuestion{
			qname:  qname,
			qtype:  binary.BigEndian.Uint16(payload[next : next+2]),
			qclass: binary.BigEndian.Uint16(payload[next+2 : next+4]),
		})
		offset = next + 4
	}

	msg.answers = make([]dnsRecord, 0, ancount)
	for i := uint16(0); i < ancount; i++ {
		rr, next, ok := parseResourceRecord(payload, offset)
		if !ok {
			return dnsMessage{}, false
		}
		msg.answers = append(msg.answers, rr)
		offset = next
	}

	msg.authorities = make([]dnsRecord, 0, nscount)
	for i := uint16(0); i < nscount; i++ {
		rr, next, ok := parseResourceRecord(payload, offset)
		if !ok {
			return dnsMessage{}, false
		}
		msg.authorities = append(msg.authorities, rr)
		offset = next
	}

	msg.additionals = make([]dnsRecord, 0, arcount)
	for i := uint16(0); i < arcount; i++ {
		rr, next, ok := parseResourceRecord(payload, offset)
		if !ok {
			return dnsMessage{}, false
		}
		msg.additionals = append(msg.additionals, rr)
		offset = next
	}

	return msg, len(msg.questions) > 0 || len(msg.answers) > 0 || len(msg.authorities) > 0 || len(msg.additionals) > 0
}

func parseResourceRecord(payload []byte, offset int) (dnsRecord, int, bool) {
	var rr dnsRecord
	name, afterName, ok := parseQName(payload, offset)
	if !ok || afterName+10 > len(payload) {
		return rr, 0, false
	}

	rtype := binary.BigEndian.Uint16(payload[afterName : afterName+2])
	rclass := binary.BigEndian.Uint16(payload[afterName+2 : afterName+4])
	ttl := binary.BigEndian.Uint32(payload[afterName+4 : afterName+8])
	rdlen := int(binary.BigEndian.Uint16(payload[afterName+8 : afterName+10]))
	rdataStart := afterName + 10
	rdataEnd := rdataStart + rdlen
	if rdataEnd > len(payload) {
		return rr, 0, false
	}

	rr.name = name
	rr.rtype = rtype
	rr.rclass = rclass
	rr.ttl = ttl
	rr.rdata = decodeRData(payload, rtype, rdataStart, rdlen, rclass, ttl)
	return rr, rdataEnd, true
}

func decodeRData(payload []byte, rtype uint16, start int, rdlen int, rclass uint16, ttl uint32) string {
	rdata := payload[start : start+rdlen]

	switch rtype {
	case 1: // A
		if rdlen == 4 {
			return net.IP(rdata).String()
		}
	case 28: // AAAA
		if rdlen == 16 {
			return net.IP(rdata).String()
		}
	case 2, 5, 12: // NS, CNAME, PTR
		if name, _, ok := parseQName(payload, start); ok {
			return name
		}
	case 15: // MX
		if rdlen >= 3 {
			pref := binary.BigEndian.Uint16(rdata[:2])
			if host, _, ok := parseQName(payload, start+2); ok {
				return fmt.Sprintf("%d %s", pref, host)
			}
			return fmt.Sprintf("%d", pref)
		}
	case 16: // TXT
		return decodeTXTStrings(rdata)
	case 6: // SOA
		mname, next, ok := parseQName(payload, start)
		if ok {
			rname, next2, ok2 := parseQName(payload, next)
			if ok2 && next2+20 <= start+rdlen {
				serial := binary.BigEndian.Uint32(payload[next2 : next2+4])
				refresh := binary.BigEndian.Uint32(payload[next2+4 : next2+8])
				retry := binary.BigEndian.Uint32(payload[next2+8 : next2+12])
				expire := binary.BigEndian.Uint32(payload[next2+12 : next2+16])
				minimum := binary.BigEndian.Uint32(payload[next2+16 : next2+20])
				return fmt.Sprintf("%s %s serial=%d refresh=%d retry=%d expire=%d min=%d", mname, rname, serial, refresh, retry, expire, minimum)
			}
		}
	case 33: // SRV
		if rdlen >= 7 {
			priority := binary.BigEndian.Uint16(rdata[0:2])
			weight := binary.BigEndian.Uint16(rdata[2:4])
			port := binary.BigEndian.Uint16(rdata[4:6])
			target := ""
			if host, _, ok := parseQName(payload, start+6); ok {
				target = host
			}
			if target != "" {
				return fmt.Sprintf("pri=%d weight=%d port=%d target=%s", priority, weight, port, target)
			}
			return fmt.Sprintf("pri=%d weight=%d port=%d", priority, weight, port)
		}
	case 41: // OPT
		return fmt.Sprintf("udp-size=%d ext-ttl=0x%08x options=%dB", rclass, ttl, rdlen)
	}

	if rdlen == 0 {
		return "-"
	}
	hexData := hex.EncodeToString(rdata)
	if len(hexData) > 64 {
		hexData = hexData[:64] + "..."
	}
	return "0x" + hexData
}

func decodeTXTStrings(rdata []byte) string {
	if len(rdata) == 0 {
		return `""`
	}

	parts := make([]string, 0, 2)
	i := 0
	for i < len(rdata) {
		n := int(rdata[i])
		i++
		if i+n > len(rdata) {
			break
		}
		parts = append(parts, string(rdata[i:i+n]))
		i += n
	}

	if len(parts) == 0 {
		return "0x" + hex.EncodeToString(rdata)
	}
	return strings.Join(parts, " ")
}

func parseQName(payload []byte, offset int) (string, int, bool) {
	labels := make([]string, 0, 4)
	pos := offset
	jumps := 0
	jumped := false
	nextOffset := 0

	for pos < len(payload) {
		labelLen := payload[pos]

		if labelLen == 0 {
			if !jumped {
				nextOffset = pos + 1
			}
			if len(labels) == 0 {
				return ".", nextOffset, true
			}
			return strings.Join(labels, "."), nextOffset, true
		}

		if labelLen&0xC0 == 0xC0 {
			if pos+1 >= len(payload) {
				return "", 0, false
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, false
			}

			pointer := int(labelLen&0x3F)<<8 | int(payload[pos+1])
			if pointer >= len(payload) {
				return "", 0, false
			}
			if !jumped {
				nextOffset = pos + 2
			}
			pos = pointer
			jumped = true
			continue
		}

		if labelLen&0xC0 != 0 || labelLen > 63 || pos+1+int(labelLen) > len(payload) {
			return "", 0, false
		}

		labels = append(labels, string(payload[pos+1:pos+1+int(labelLen)]))
		pos += 1 + int(labelLen)
	}

	return "", 0, false
}

func qtypeToString(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 41:
		return "OPT"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func qclassToString(qclass uint16) string {
	switch qclass {
	case 1:
		return "IN"
	case 3:
		return "CH"
	case 4:
		return "HS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("CLASS%d", qclass)
	}
}

func rcodeToString(rcode uint8) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}
