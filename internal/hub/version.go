package hub

import "crypto/rand"

// Version — build version (overridden via -ldflags).
func Version() string { return version }

func crandRead(b []byte) { _, _ = rand.Read(b) }
