package hub

import "crypto/rand"

// Version — версия сборки (переопределяется -ldflags).
func Version() string { return version }

func crandRead(b []byte) { _, _ = rand.Read(b) }
