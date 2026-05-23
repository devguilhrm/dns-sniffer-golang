//go:build windows

package sniffer

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	snapshotLen = 65535
)

func Run() {
	opts, ok := parseArgs()
	if !ok {
		os.Exit(1)
	}
	if opts.listInterfaces {
		if err := listInterfaces(); err != nil {
			fmt.Fprintf(os.Stderr, "Erro ao listar interfaces: %v\n", err)
			os.Exit(1)
		}
		return
	}

	deviceName, err := resolveWindowsCaptureDevice(opts.iface)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	handle, err := pcap.OpenLive(deviceName, snapshotLen, true, pcap.BlockForever)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro ao abrir captura em %s: %v\nVerifique se o Npcap esta instalado e execute como Administrador.\n", deviceName, err)
		os.Exit(1)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("ip and (udp port 53 or tcp port 53)"); err != nil {
		fmt.Fprintf(os.Stderr, "Erro ao aplicar filtro BPF: %v\n", err)
		os.Exit(1)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	fmt.Printf("[*] sniffer ativo em %s (%s)...\n", opts.iface, deviceName)

	var dnsPackets uint64
	uniqueDomains := make(map[string]struct{})
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()

	for {
		select {
		case <-stop:
			fmt.Printf("\n[*] encerrado.\n[*] pacotes DNS: %d\n[*] dominios unicos: %d\n", dnsPackets, len(uniqueDomains))
			return
		case packet, ok := <-packets:
			if !ok {
				fmt.Printf("\n[*] encerrado.\n[*] pacotes DNS: %d\n[*] dominios unicos: %d\n", dnsPackets, len(uniqueDomains))
				return
			}
			pkt, ok := parsedPacketFromGopacket(packet)
			if !ok {
				continue
			}
			if opts.targetIP != "" && pkt.srcIP != opts.targetIP {
				continue
			}

			msg, ok := parseDNSMessage(pkt.dnsPayload)
			if !ok {
				continue
			}

			dnsPackets++
			addDomainsFromMessage(uniqueDomains, msg)
			printDNSMessage(opts, pkt, msg, len(packet.Data()))
		}
	}
}

func parsedPacketFromGopacket(packet gopacket.Packet) (parsedPacket, bool) {
	var out parsedPacket

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return out, false
	}

	ip := ipLayer.(*layers.IPv4)

	out.srcIP = ip.SrcIP.String()
	out.dstIP = ip.DstIP.String()

	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		if udp.SrcPort != layers.UDPPort(dnsPort) && udp.DstPort != layers.UDPPort(dnsPort) {
			return out, false
		}
		out.srcPort = uint16(udp.SrcPort)
		out.dstPort = uint16(udp.DstPort)
		out.transport = "UDP"
		out.dnsPayload = udp.Payload
	} else if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		if tcp.SrcPort != layers.TCPPort(dnsPort) && tcp.DstPort != layers.TCPPort(dnsPort) {
			return out, false
		}
		dnsPayload, ok := decodeDNSTCPPayload(tcp.Payload)
		if !ok {
			return out, false
		}
		out.srcPort = uint16(tcp.SrcPort)
		out.dstPort = uint16(tcp.DstPort)
		out.transport = "TCP"
		out.dnsPayload = dnsPayload
	} else {
		return out, false
	}

	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		out.srcMAC = ethLayer.(*layers.Ethernet).SrcMAC.String()
	}

	return out, out.srcIP != ""
}

func resolveWindowsCaptureDevice(ifaceName string) (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("erro ao listar interfaces de captura (Npcap): %w", err)
	}

	// Allow direct use of the pcap device name (e.g. \Device\NPF_{GUID}).
	for _, dev := range devices {
		if dev.Name == ifaceName {
			return dev.Name, nil
		}
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", fmt.Errorf("erro ao localizar interface %s: %w", ifaceName, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return "", fmt.Errorf("erro ao ler enderecos da interface %s: %w", ifaceName, err)
	}

	ipv4Set := map[string]struct{}{}
	for _, addr := range addrs {
		ip := addrToIPv4(addr)
		if ip != "" {
			ipv4Set[ip] = struct{}{}
		}
	}
	if len(ipv4Set) == 0 {
		return "", fmt.Errorf("interface %s nao possui IPv4", ifaceName)
	}

	for _, dev := range devices {
		for _, addr := range dev.Addresses {
			ip := addr.IP.To4()
			if ip == nil {
				continue
			}
			if _, ok := ipv4Set[ip.String()]; ok {
				return dev.Name, nil
			}
		}
	}

	var hints []string
	for _, dev := range devices {
		if strings.TrimSpace(dev.Description) != "" {
			hints = append(hints, fmt.Sprintf("%s (%s)", dev.Name, dev.Description))
			continue
		}
		hints = append(hints, dev.Name)
	}
	return "", fmt.Errorf("nao foi possivel mapear a interface %s para um device Npcap. Devices disponiveis: %s", ifaceName, strings.Join(hints, " | "))
}
