// Command ceremony runs the Groth16 Phase 2 contribution chain of one frozen
// circuit: inspect a public Phase 1 ptau, initialize the challenge, contribute
// locally, verify a transcript directory, and export the final keystore.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/cf/gnark-plonky2-verifier/worker"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: ceremony <command> [flags]

commands:
  inspect-ptau  report a Phase 1 ptau file: sections, digest, point and pairing checks
  init          derive the initial challenge from a frozen R1CS and a public ptau
  contribute    apply one local contribution to a chain state file
  verify        verify a transcript directory and optionally its frozen inputs
  export        derive keystore files from a verified transcript chain
`)
}

func required(flags *flag.FlagSet, names ...string) error {
	for _, name := range names {
		if flags.Lookup(name).Value.String() == "" {
			return fmt.Errorf("flag --%s is required", name)
		}
	}
	return nil
}

func runInspect(args []string) error {
	flags := flag.NewFlagSet("inspect-ptau", flag.ExitOnError)
	ptauPath := flags.String("ptau", "", "path to the public ptau file")
	expectedSha256 := flags.String("expect-sha256", "", "sha256 the ptau file must match")
	domainPower := flags.Uint("domain-power", 0, "domain power of the consumed prefix to verify (0 = the whole file)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := required(flags, "ptau"); err != nil {
		return err
	}
	return worker.CeremonyInspectPtau(*ptauPath, *expectedSha256, *domainPower)
}

func runInit(args []string) error {
	flags := flag.NewFlagSet("init", flag.ExitOnError)
	r1csPath := flags.String("r1cs", "", "path to the frozen circuit_groth16.bin")
	ptauPath := flags.String("ptau", "", "path to the public ptau file")
	outDir := flags.String("out", "", "transcript directory to create")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := required(flags, "r1cs", "ptau", "out"); err != nil {
		return err
	}
	return worker.CeremonyInit(*r1csPath, *ptauPath, *outDir)
}

func runContribute(args []string) error {
	flags := flag.NewFlagSet("contribute", flag.ExitOnError)
	challengePath := flags.String("challenge", "", "path to the downloaded chain state file")
	responsePath := flags.String("response", "", "path of the response file to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := required(flags, "challenge", "response"); err != nil {
		return err
	}
	receipt, err := worker.CeremonyContribute(*challengePath, *responsePath)
	if err != nil {
		return err
	}
	receiptBytes, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(receiptBytes))
	return nil
}

func runVerify(args []string) error {
	flags := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := flags.String("dir", "", "transcript directory to verify")
	ptauPath := flags.String("ptau", "", "public ptau pinned by the transcript")
	r1csPath := flags.String("r1cs", "", "frozen circuit_groth16.bin pinned by the transcript")
	record := flags.Bool("record", false, "write the accepted contribution records into transcript.json")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := required(flags, "dir"); err != nil {
		return err
	}
	return worker.CeremonyVerify(*dir, *ptauPath, *r1csPath, *record)
}

func runExport(args []string) error {
	flags := flag.NewFlagSet("export", flag.ExitOnError)
	dir := flags.String("dir", "", "verified transcript directory")
	ptauPath := flags.String("ptau", "", "public ptau pinned by the transcript")
	r1csPath := flags.String("r1cs", "", "frozen circuit_groth16.bin pinned by the transcript")
	keystoreOut := flags.String("keystore-out", "", "keystore directory to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := required(flags, "dir", "ptau", "r1cs", "keystore-out"); err != nil {
		return err
	}
	return worker.CeremonyExport(*dir, *ptauPath, *r1csPath, *keystoreOut)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "inspect-ptau":
		err = runInspect(os.Args[2:])
	case "init":
		err = runInit(os.Args[2:])
	case "contribute":
		err = runContribute(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "export":
		err = runExport(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ceremony] error: %v\n", err)
		os.Exit(1)
	}
}
