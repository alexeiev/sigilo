package main

import (
	"flag"
	"fmt"
)

const generalHelp = `Usage: sigiloctl <command> [options]

Manage one-time secret links. Encryption and decryption happen locally.

Commands
  create       Create a one-time link from a secret
  list         List or filter one page of your links
  get ID       Show metadata for your link
  summary      Count your links by status
  revoke ID    Revoke your link
  consume      Reveal and decrypt a link once

Connection options
  -u, --origin URL          HTTPS origin, or SIGILO_ORIGIN
  -t, --token TOKEN         Use SIGILO_TOKEN or --bearer-file to keep tokens out of arguments
  -c, --ca-file FILE        Trusted CA bundle, or SIGILO_CA_FILE

Examples
  sigiloctl list -u https://sigilo.example -S active -n 10
  sigiloctl create -u https://sigilo.example -e 30m --show-link
  sigiloctl help create

Use sigiloctl <command> --help for all options and sigiloctl -v or --version for the version.
`

var commandExamples = map[string]string{
	"create":  "sigiloctl create -u https://sigilo.example -e 30m --show-link\n  secret_source | sigiloctl create -u https://sigilo.example --pipe-output | receiver",
	"list":    "sigiloctl list -u https://sigilo.example -S active -n 10",
	"get":     "sigiloctl get -u https://sigilo.example ID",
	"summary": "sigiloctl summary -u https://sigilo.example",
	"revoke":  "sigiloctl revoke -u https://sigilo.example ID",
	"consume": "link_source | sigiloctl consume -u https://sigilo.example --pipe-output | receiver",
}

func addShortOptions(flags *flag.FlagSet) map[string]string {
	aliases := map[string]string{
		"origin": "u", "token": "t", "ca-file": "c",
		"secret": "s", "public": "p", "limit": "n", "expire": "e", "status": "S",
	}
	for long, short := range aliases {
		if option := flags.Lookup(long); option != nil {
			flags.Var(option.Value, short, option.Usage)
		}
	}
	return aliases
}

func printCommandHelp(flags *flag.FlagSet, aliases map[string]string) {
	out := flags.Output()
	positional := ""
	if flags.Name() == "get" || flags.Name() == "revoke" {
		positional = " ID"
	}
	fmt.Fprintf(out, "Usage: sigiloctl %s [options]%s\n\nOptions\n", flags.Name(), positional)
	flags.VisitAll(func(option *flag.Flag) {
		if len(option.Name) == 1 {
			return
		}
		name := "--" + option.Name
		if short := aliases[option.Name]; short != "" {
			name = "-" + short + ", " + name
		}
		fmt.Fprintf(out, "  %-22s %s\n", name, option.Usage)
	})
	fmt.Fprintln(out, "  -h, --help             Show this help")
	fmt.Fprintf(out, "\nExample\n  %s\n", commandExamples[flags.Name()])
}
