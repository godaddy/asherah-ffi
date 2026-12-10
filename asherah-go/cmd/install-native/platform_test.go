package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestAssetNameForPlatform(t *testing.T) {
	tests := []struct {
		goos, goarch string
		musl         bool
		want         string
	}{
		{"linux", "amd64", false, "libasherah-x64.so"},
		{"linux", "arm64", false, "libasherah-arm64.so"},
		{"linux", "amd64", true, "libasherah-x64-musl.so"},
		{"linux", "arm64", true, "libasherah-arm64-musl.so"},
		{"darwin", "arm64", false, "libasherah-arm64.dylib"},
		{"windows", "amd64", false, "libasherah-x64.dll"},
	}
	for _, tt := range tests {
		got, err := assetNameForPlatform(tt.goos, tt.goarch, tt.musl)
		if err != nil {
			t.Errorf("assetNameForPlatform(%s, %s, %v) error: %v", tt.goos, tt.goarch, tt.musl, err)
			continue
		}
		if got != tt.want {
			t.Errorf("assetNameForPlatform(%s, %s, %v) = %q, want %q", tt.goos, tt.goarch, tt.musl, got, tt.want)
		}
	}
}

func TestAssetNameForPlatformRejectsMuslOffLinux(t *testing.T) {
	if _, err := assetNameForPlatform("darwin", "arm64", true); err == nil {
		t.Fatal("musl on darwin should be rejected")
	}
}

func TestResolveMusl(t *testing.T) {
	isMusl := func() bool { return true }
	isGnu := func() bool { return false }
	tests := []struct {
		goos, libc string
		detect     func() bool
		want       bool
	}{
		{"linux", "auto", isMusl, true},
		{"linux", "auto", isGnu, false},
		{"darwin", "auto", isMusl, false}, // detection only applies to linux
		{"linux", "gnu", isMusl, false},
		{"linux", "musl", isGnu, true},
	}
	for _, tt := range tests {
		got, err := resolveMusl(tt.goos, tt.libc, tt.detect)
		if err != nil {
			t.Errorf("resolveMusl(%s, %s) error: %v", tt.goos, tt.libc, err)
			continue
		}
		if got != tt.want {
			t.Errorf("resolveMusl(%s, %s) = %v, want %v", tt.goos, tt.libc, got, tt.want)
		}
	}
}

func TestResolveMuslRejectsBadInput(t *testing.T) {
	if _, err := resolveMusl("linux", "uclibc", func() bool { return false }); err == nil {
		t.Error("unknown --libc value should be rejected")
	}
	if _, err := resolveMusl("windows", "musl", func() bool { return false }); err == nil {
		t.Error("--libc=musl on windows should be rejected")
	}
}

func TestIsMuslInterpreter(t *testing.T) {
	tests := []struct {
		interp string
		want   bool
	}{
		{"/lib/ld-musl-x86_64.so.1", true},
		{"/lib/ld-musl-aarch64.so.1", true},
		{"/lib64/ld-linux-x86-64.so.2", false},
		{"/lib/ld-linux-aarch64.so.1", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isMuslInterpreter(tt.interp); got != tt.want {
			t.Errorf("isMuslInterpreter(%q) = %v, want %v", tt.interp, got, tt.want)
		}
	}
}

func TestElfInterpreter(t *testing.T) {
	dir := t.TempDir()

	musl := filepath.Join(dir, "musl")
	writeELF(t, musl, "/lib/ld-musl-x86_64.so.1")
	if got, err := elfInterpreter(musl); err != nil || got != "/lib/ld-musl-x86_64.so.1" {
		t.Errorf("elfInterpreter(musl) = %q, %v", got, err)
	}

	glibc := filepath.Join(dir, "glibc")
	writeELF(t, glibc, "/lib64/ld-linux-x86-64.so.2")
	if got, err := elfInterpreter(glibc); err != nil || got != "/lib64/ld-linux-x86-64.so.2" {
		t.Errorf("elfInterpreter(glibc) = %q, %v", got, err)
	}

	static := filepath.Join(dir, "static")
	writeELF(t, static, "")
	if _, err := elfInterpreter(static); err == nil {
		t.Error("a binary without PT_INTERP should return an error")
	}

	notELF := filepath.Join(dir, "script")
	if err := os.WriteFile(notELF, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := elfInterpreter(notELF); err == nil {
		t.Error("a non-ELF file should return an error")
	}
}

// writeELF writes a minimal 64-bit little-endian ELF executable to path. When interp is
// non-empty it has one PT_INTERP program header pointing at interp; otherwise it has none.
func writeELF(t *testing.T, path, interp string) {
	t.Helper()
	const ehdrSize, phdrSize = 64, 56
	var phnum uint16
	if interp != "" {
		phnum = 1
	}
	buf := new(bytes.Buffer)
	hdr := elf.Header64{
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     ehdrSize,
		Ehsize:    ehdrSize,
		Phentsize: phdrSize,
		Phnum:     phnum,
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	hdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	if err := binary.Write(buf, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	if interp != "" {
		data := append([]byte(interp), 0)
		ph := elf.Prog64{
			Type:   uint32(elf.PT_INTERP),
			Flags:  uint32(elf.PF_R),
			Off:    ehdrSize + phdrSize,
			Filesz: uint64(len(data)),
			Memsz:  uint64(len(data)),
			Align:  1,
		}
		if err := binary.Write(buf, binary.LittleEndian, ph); err != nil {
			t.Fatal(err)
		}
		buf.Write(data)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
}
