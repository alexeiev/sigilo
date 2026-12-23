package main

import (
	"flag"
	"fmt"
)

const generalHelp = `sigiloctl — Share secrets through temporary, one-time links with Sigilo.
Encryption and decryption happen locally.
Author: Alexeiev Farias de Araújo (https://github.com/alexeiev)

Usage: sigiloctl <command> [options]

Commands
  create       Create a one-time link from a secret
  list         List or filter one page of your links
  get ID       Show metadata for your link
  summary      Count your links by status
  revoke ID    Revoke your link
  consume      Reveal and decrypt a link once

Connection options (after the command)
  -u, --url URL           Sigilo HTTPS URL, without a path or trailing slash
                          Defaults to SIGILO_ORIGIN
      --origin URL        Alias for --url
  -t, --token TOKEN       Bearer token. For automation, use SIGILO_TOKEN or --bearer-file
      --bearer-file FILE  Private credential file (or SIGILO_BEARER_FILE)
  -c, --ca-file FILE      Trusted CA in PEM format (or SIGILO_CA_FILE)

Help and version
  -h, --help          Show this help
  -v, --version       Show the CLI version
  help COMMAND        Show options and examples for a command

Examples (with SIGILO_TOKEN set for management commands)
  sigiloctl create -u https://sigilo.example -e 30m --show-link
  sigiloctl list -u https://sigilo.example -S active -n 10
  sigiloctl summary -u https://sigilo.example
  sigiloctl create --help
  See "sigiloctl help create" for an Ansible example.
`

var commandExamples = map[string]string{
	"create": `  sigiloctl create -u https://sigilo.example -e 30m --show-link
  secret_source | sigiloctl create --url https://sigilo.example --public --pipe-output | receiver

Ansible (requires community.general for email)
  - name: Create a one-time Sigilo link
    ansible.builtin.command:
      argv: [sigiloctl, create, --expire, 30m, --pipe-output]
      stdin: "{{ sigilo_secret }}"
      stdin_add_newline: false
    environment:
      SIGILO_ORIGIN: "{{ sigilo_url }}"
      SIGILO_TOKEN: "{{ sigilo_token }}"
      SIGILO_CA_FILE: "{{ sigilo_ca_file }}"
    register: sigilo_created
    no_log: true

  - name: Email the Sigilo link
    community.general.mail:
      host: "{{ smtp_host }}"
      port: 587
      secure: starttls
      sender: "{{ smtp_sender }}"
      to: "{{ sigilo_recipient }}"
      subject: "One-time Sigilo link"
      body: "{{ sigilo_created.stdout }}"
    no_log: true

Use the CA PEM path on the host running sigiloctl. Omit SIGILO_CA_FILE if
that host already trusts the issuing CA. Provide the secret and token
through Ansible Vault or your automation platform's credentials.`,
	"list":    "  sigiloctl list -u https://sigilo.example -S active -n 10",
	"get":     "  sigiloctl get -u https://sigilo.example ID",
	"summary": "  sigiloctl summary -u https://sigilo.example",
	"revoke":  "  sigiloctl revoke -u https://sigilo.example ID",
	"consume": "  link_source | sigiloctl consume -u https://sigilo.example --pipe-output | receiver",
}

func addShortOptions(flags *flag.FlagSet) map[string]string {
	aliases := map[string]string{
		"url": "u", "token": "t", "ca-file": "c",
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
		value, usage := flag.UnquoteUsage(option)
		if value != "" {
			name += " " + value
		}
		fmt.Fprintf(out, "  %-24s %s\n", name, usage)
	})
	fmt.Fprintln(out, "  -h, --help               Show this help")
	fmt.Fprintf(out, "\nExamples\n%s\n", commandExamples[flags.Name()])
}
