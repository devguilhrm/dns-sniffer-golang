package sniffer

import (
	"encoding/binary"
	"fmt"
	"net"
)

const (
	ethernetHeaderLen = 14
	udpHeaderLen      = 8
	tcpHeaderMinLen   = 20
	etherTypeIPv4     = 0x0800
	protocolUDP       = 17
	protocolTCP       = 6
	dnsPort           = 53
)

type parsedPacket struct {
	srcIP      string
	dstIP      string
	srcMAC     string
	srcPort    uint16
	dstPort    uint16
	transport  string
	dnsPayload []byte
}

func parseDNSPacket(frame []byte) (parsedPacket, bool) {
	var out parsedPacket
	if len(frame) < ethernetHeaderLen {
		return out, false
	}

	etherType := binary.BigEndian.Uint16(frame[12:14])
	if etherType != etherTypeIPv4 {
		return out, false
	}

	ipOffset := ethernetHeaderLen
	if len(frame) < ipOffset+20 {
		return out, false
	}

	ip := frame[ipOffset:]
	version := (ip[0] >> 4) & 0x0F
	ihl := int(ip[0]&0x0F) * 4
	if version != 4 || ihl < 20 || len(frame) < ipOffset+ihl {
		return out, false
	}

	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen < ihl || len(frame) < ipOffset+totalLen {
		return out, false
	}

	out.srcIP = net.IP(ip[12:16]).String()
	out.dstIP = net.IP(ip[16:20]).String()
	out.srcMAC = formatMAC(frame[6:12])
	transportOffset := ipOffset + ihl
	transportLen := totalLen - ihl

	switch ip[9] {
	case protocolUDP:
		if transportLen < udpHeaderLen || transportOffset+transportLen > len(frame) {
			return out, false
		}
		udp := frame[transportOffset : transportOffset+transportLen]
		udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
		if udpLen < udpHeaderLen || udpLen > len(udp) {
			return out, false
		}

		srcPort := binary.BigEndian.Uint16(udp[0:2])
		dstPort := binary.BigEndian.Uint16(udp[2:4])
		if srcPort != dnsPort && dstPort != dnsPort {
			return out, false
		}

		out.srcPort = srcPort
		out.dstPort = dstPort
		out.transport = "UDP"
		out.dnsPayload = udp[udpHeaderLen:udpLen]
	case protocolTCP:
		if transportLen < tcpHeaderMinLen || transportOffset+transportLen > len(frame) {
			return out, false
		}
		tcp := frame[transportOffset : transportOffset+transportLen]
		dataOffset := int((tcp[12] >> 4) * 4)
		if dataOffset < tcpHeaderMinLen || dataOffset > len(tcp) {
			return out, false
		}

		srcPort := binary.BigEndian.Uint16(tcp[0:2])
		dstPort := binary.BigEndian.Uint16(tcp[2:4])
		if srcPort != dnsPort && dstPort != dnsPort {
			return out, false
		}

		dnsPayload, ok := decodeDNSTCPPayload(tcp[dataOffset:])
		if !ok {
			return out, false
		}

		out.srcPort = srcPort
		out.dstPort = dstPort
		out.transport = "TCP"
		out.dnsPayload = dnsPayload
	default:
		return out, false
	}

	return out, out.srcIP != ""
}

func decodeDNSTCPPayload(tcpPayload []byte) ([]byte, bool) {
	// DNS over TCP starts with a 2-byte length prefix.
	if len(tcpPayload) < 2 {
		return nil, false
	}
	msgLen := int(binary.BigEndian.Uint16(tcpPayload[:2]))
	if msgLen <= 0 || len(tcpPayload) < 2+msgLen {
		return nil, false
	}
	return tcpPayload[2 : 2+msgLen], true
}

func formatMAC(p []byte) string {
	if len(p) < 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5])
}
