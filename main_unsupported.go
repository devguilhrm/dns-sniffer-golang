//go:build !linux && !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "Este sniffer usa AF_PACKET e precisa ser compilado/rodado no Linux.")
	os.Exit(1)
}
