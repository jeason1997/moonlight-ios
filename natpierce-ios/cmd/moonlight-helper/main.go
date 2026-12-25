package main

import (
	"flag"
	"log"

	"natpierce.local/core/internal/core"
)

func main() {
	listen := flag.String("listen", "10.6.22.1:45890", "NatPierce virtual-interface address and helper UDP port")
	flag.Parse()
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	if err := core.RunMoonlightHelper(*listen); err != nil {
		log.Fatal(err)
	}
}
