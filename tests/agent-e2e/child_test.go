package agente2e_test

// childSource is the child process the `run --` assertions hand to skret: a
// probe that prints one injected variable or exits with a given code, so the
// assertions have no shell dependency on any platform. It is its own program,
// built by buildProgram, not this test binary re-executed: under
// `go test -cover` the test binary is instrumented for a package with no
// statements, and the Go coverage runtime then writes
// "program not built with -cover" to stderr each time the binary starts,
// which `skret run` passes through on the stream the contract requires to be
// empty.
//
//	AGENT_E2E_CHILD_MODE=print-env  print the variable AGENT_E2E_CHILD_ENV names
//	AGENT_E2E_CHILD_MODE=exit       exit with the code in AGENT_E2E_CHILD_EXIT
const childSource = `package main

import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	switch os.Getenv("AGENT_E2E_CHILD_MODE") {
	case "print-env":
		fmt.Println(os.Getenv(os.Getenv("AGENT_E2E_CHILD_ENV")))
	case "exit":
		code, _ := strconv.Atoi(os.Getenv("AGENT_E2E_CHILD_EXIT"))
		os.Exit(code)
	default:
		fmt.Fprintln(os.Stderr, "agent e2e child: unknown AGENT_E2E_CHILD_MODE")
		os.Exit(2)
	}
}
`
