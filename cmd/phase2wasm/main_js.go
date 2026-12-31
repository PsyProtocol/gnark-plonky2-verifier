//go:build js && wasm

// The host worker owns the lifetime of the Go runtime. Never send the
// participant's randomness or any intermediate state back to JavaScript.
package main

import (
	"crypto/sha256"
	"syscall/js"

	"github.com/cf/gnark-plonky2-verifier/worker"
)

func contribute(_ js.Value, args []js.Value) (result any) {
	defer func() {
		if recover() != nil {
			result = js.Null()
		}
	}()
	array := js.Global().Get("Uint8Array")
	if len(args) != 1 || !args[0].InstanceOf(array) {
		return js.Null()
	}
	// The first contribution appends a SHA-256 digest. Reuse this private
	// copy for the response instead of growing the WASM heap a second time.
	n := args[0].Length()
	raw := make([]byte, n, n+sha256.Size)
	if js.CopyBytesToGo(raw, args[0]) != len(raw) {
		return js.Null()
	}
	response, err := worker.ContributePhase2Into(raw, raw)
	if err != nil {
		return js.Null()
	}
	out := array.New(len(response))
	js.CopyBytesToJS(out, response)
	return out
}

func main() {
	js.Global().Set("contribute", js.FuncOf(contribute))
	select {}
}
