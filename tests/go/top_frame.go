// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Traps in a goroutine for tests/c-abi/test_go_ptrace.c. The names of the
// three functions and their order are part of the test.
package main

import "runtime"

//go:noinline
func leaf() {
	runtime.Breakpoint()
}

//go:noinline
func middle(n int) int {
	var pad [64]int
	pad[n] = n
	leaf()
	return pad[n]
}

//go:noinline
func outer(done chan int) {
	done <- middle(7)
}

func main() {
	done := make(chan int)
	go outer(done)
	<-done
}
