package sniffer

import (
	"fmt"
	"net"
	"os"
	"time"
)

const (
	colorReset       = "\033[0m"
	colorGray        = "\033[90m"
	colorBlue        = "\033[34m"
	colorGreenBright = "\033[92m"
	colorYellow      = "\033[33m"
)

func currentTimeHMS() string {
	return time.Now().Format("15:04:05")
}

func colorize(text, ansi string, enabled bool) string {
	if !enabled {
		return text
	}
	return ansi + text + colorReset
}

func isValidIPv4(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() != nil
}

func appendLogLine(path, line string) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = fmt.Fprintln(out, line)
	return err
}
