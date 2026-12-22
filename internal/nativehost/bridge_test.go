package nativehost

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func bridgeSocketPath(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "lpbr-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

type frameResult struct {
	payload []byte
	err     error
}

// A ponte não interpreta o conteúdo: apenas copia frames nos dois sentidos.
func TestBridgeRelaysFrames(t *testing.T) {
	path := bridgeSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv(SocketEnv, path)

	request := []byte(`{"id":"1","type":"hello","data":{"origin":"chrome-extension://x"}}`)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		frame, err := ReadFrame(conn)
		if err != nil {
			return
		}
		_ = WriteFrame(conn, frame)
	}()

	stdinR, stdinW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- RunBridge(stdinR, outW) }()

	if err := WriteFrame(stdinW, request); err != nil {
		t.Fatal(err)
	}
	resCh := make(chan frameResult, 1)
	go func() {
		payload, err := ReadFrame(outR)
		resCh <- frameResult{payload: payload, err: err}
	}()
	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("leitura da resposta: %v", res.err)
		}
		if !bytes.Equal(res.payload, request) {
			t.Fatalf("frame alterado pela ponte: %q", res.payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge não devolveu resposta")
	}
	_ = stdinW.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunBridge: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunBridge não encerrou após EOF")
	}
}
