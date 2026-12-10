package main

import (
	"os"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
