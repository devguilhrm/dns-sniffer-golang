package sniffer

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

type options struct {
	iface          string
	targetIP       string
	logPath        string
	verbose        bool
	color          bool
	listInterfaces bool
}

func parseArgs() (options, bool) {
	var opts options
	flag.StringVar(&opts.iface, "i", "", "interface de rede")
	flag.StringVar(&opts.targetIP, "t", "", "filtra por IP de origem")
	flag.StringVar(&opts.logPath, "o", "", "arquivo de log")
	flag.BoolVar(&opts.verbose, "v", false, "modo verbose")
	flag.BoolVar(&opts.color, "color", true, "habilita cores ANSI")
	flag.BoolVar(&opts.listInterfaces, "list-interfaces", false, "lista interfaces e sai")
	flag.Usage = func() {
		fmt.Fprintf(
			flag.CommandLine.Output(),
			"Uso: %s -i <interface> [-t ip] [-v] [-o arquivo.log] [-color=false] [-list-interfaces]\n",
			os.Args[0],
		)
	}
	flag.Parse()

	if opts.listInterfaces {
		return opts, true
	}
	if opts.iface == "" {
		flag.Usage()
		return opts, false
	}
	if opts.targetIP != "" && !isValidIPv4(opts.targetIP) {
		fmt.Fprintf(os.Stderr, "IP alvo invalido: %s\n", opts.targetIP)
		return opts, false
	}
	return opts, true
}

func listInterfaces() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}

	fmt.Println("[*] interfaces disponiveis:")
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		ipv4 := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			ip := addrToIPv4(addr)
			if ip != "" {
				ipv4 = append(ipv4, ip)
			}
		}
		if len(ipv4) == 0 {
			fmt.Printf("  - %s (idx=%d) ipv4=nenhum\n", iface.Name, iface.Index)
			continue
		}
		fmt.Printf("  - %s (idx=%d) ipv4=%s\n", iface.Name, iface.Index, strings.Join(ipv4, ","))
	}
	return nil
}

func addrToIPv4(addr net.Addr) string {
	switch v := addr.(type) {
	case *net.IPNet:
		ip := v.IP.To4()
		if ip != nil {
			return ip.String()
		}
	case *net.IPAddr:
		ip := v.IP.To4()
		if ip != nil {
			return ip.String()
		}
	}
	return ""
}

func printDNSMessage(opts options, pkt parsedPacket, msg dnsMessage, frameLen int) {
	ts := currentTimeHMS()

	direction := "Q"
	if msg.isResponse {
		direction = "R"
	}
	base := fmt.Sprintf("%s:%d -> %s:%d %s %s id=0x%04x",
		pkt.srcIP, pkt.srcPort, pkt.dstIP, pkt.dstPort, pkt.transport, direction, msg.id)

	if len(msg.questions) == 0 {
		line := fmt.Sprintf("%s %s", colorize("["+ts+"]", colorGray, opts.color), colorize(base, colorBlue, opts.color))
		if msg.isResponse {
			line += " " + colorize(rcodeToString(msg.rcode), colorYellow, opts.color)
		}
		fmt.Println(line)
		appendLogSafely(opts.logPath, fmt.Sprintf("[%s] %s", ts, base))
		return
	}

	for _, q := range msg.questions {
		qtype := qtypeToString(q.qtype)
		qclass := qclassToString(q.qclass)
		mainLine := fmt.Sprintf("%s %s  ->  %s %s/%s",
			colorize("["+ts+"]", colorGray, opts.color),
			colorize(base, colorBlue, opts.color),
			colorize(q.qname, colorGreenBright, opts.color),
			colorize(qtype, colorYellow, opts.color),
			qclass,
		)
		if msg.isResponse {
			mainLine += " " + colorize(rcodeToString(msg.rcode), colorYellow, opts.color)
		}
		if opts.verbose {
			srcMAC := pkt.srcMAC
			if srcMAC == "" {
				srcMAC = "n/a"
			}
			mainLine += fmt.Sprintf(" len=%d mac=%s", frameLen, srcMAC)
		}
		fmt.Println(mainLine)

		logLine := fmt.Sprintf("[%s] %s -> %s %s/%s", ts, base, q.qname, qtype, qclass)
		if msg.isResponse {
			logLine += " " + rcodeToString(msg.rcode)
		}
		if opts.verbose {
			srcMAC := pkt.srcMAC
			if srcMAC == "" {
				srcMAC = "n/a"
			}
			logLine += fmt.Sprintf(" len=%d mac=%s", frameLen, srcMAC)
		}
		appendLogSafely(opts.logPath, logLine)
	}

	if opts.verbose {
		printRRSection(ts, opts, "AN", msg.answers)
		printRRSection(ts, opts, "NS", msg.authorities)
		printRRSection(ts, opts, "AR", msg.additionals)
	}
}

func printRRSection(ts string, opts options, label string, records []dnsRecord) {
	for _, rr := range records {
		text := fmt.Sprintf("%s %s %s %s ttl=%d %s",
			label,
			rr.name,
			qtypeToString(rr.rtype),
			qclassToString(rr.rclass),
			rr.ttl,
			rr.rdata,
		)
		fmt.Println(colorize("  "+text, colorGray, opts.color))
		appendLogSafely(opts.logPath, fmt.Sprintf("[%s] %s", ts, text))
	}
}

func appendLogSafely(path string, line string) {
	if path == "" {
		return
	}
	if err := appendLogLine(path, line); err != nil {
		fmt.Fprintf(os.Stderr, "Erro ao escrever log: %v\n", err)
	}
}

func addDomainsFromMessage(uniqueDomains map[string]struct{}, msg dnsMessage) {
	for _, q := range msg.questions {
		if q.qname != "" && q.qname != "." {
			uniqueDomains[q.qname] = struct{}{}
		}
	}
	for _, rr := range msg.answers {
		if rr.name != "" && rr.name != "." {
			uniqueDomains[rr.name] = struct{}{}
		}
	}
	for _, rr := range msg.authorities {
		if rr.name != "" && rr.name != "." {
			uniqueDomains[rr.name] = struct{}{}
		}
	}
	for _, rr := range msg.additionals {
		if rr.name != "" && rr.name != "." {
			uniqueDomains[rr.name] = struct{}{}
		}
	}
}
