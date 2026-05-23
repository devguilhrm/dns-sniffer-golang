//go:build !linux && !windows

package sniffer

import (
	"fmt"
	"os"
)

func Run() {
	fmt.Fprintln(os.Stderr, "Sistema operacional nao suportado. Este sniffer possui implementacoes para Linux e Windows.")
	os.Exit(1)
}
