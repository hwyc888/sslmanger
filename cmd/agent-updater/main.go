package main

import (
	"fmt"
	"os"

	"github.com/hwyc888/sslmanger/internal/agentupdate"
)

func main() {
	if err := agentupdate.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
