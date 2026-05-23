//go:build linux

package sniffer

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	ethPAll    = 0x0003
	bufferSize = 65536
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

	fd, err := openRawSocket(opts.iface)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer syscall.Close(fd)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	fmt.Printf("[*] sniffer ativo em %s...\n", opts.iface)

	var dnsPackets uint64
	uniqueDomains := make(map[string]struct{})
	buffer := make([]byte, bufferSize)

	for {
		select {
		case <-stop:
			fmt.Printf("\n[*] encerrado.\n[*] pacotes DNS: %d\n[*] dominios unicos: %d\n", dnsPackets, len(uniqueDomains))
			return
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buffer, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			fmt.Fprintf(os.Stderr, "Erro em recvfrom: %v\n", err)
			break
		}

		pkt, ok := parseDNSPacket(buffer[:n])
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
		printDNSMessage(opts, pkt, msg, n)
	}

	fmt.Printf("\n[*] encerrado.\n[*] pacotes DNS: %d\n[*] dominios unicos: %d\n", dnsPackets, len(uniqueDomains))
}

func openRawSocket(ifaceName string) (int, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return -1, fmt.Errorf("erro ao localizar interface %s: %w", ifaceName, err)
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return -1, fmt.Errorf("erro ao abrir raw socket: %w\nExecute como root ou conceda CAP_NET_RAW.", err)
	}

	addr := &syscall.SockaddrLinklayer{
		Protocol: htons(ethPAll),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("erro ao vincular interface %s: %w", ifaceName, err)
	}

	timeout := syscall.NsecToTimeval(time.Second.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("erro ao configurar timeout do socket: %w", err)
	}

	return fd, nil
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}
