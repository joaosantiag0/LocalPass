package main

import (
	"net"
	"net/http"
	"testing"
)

// A4: se o Listen falhar (porta ocupada), o navegador não pode ser aberto.
func TestServeHTTPDoesNotOpenBrowserWhenPortIsBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	called := false
	err = serveHTTP(ln.Addr().String(), http.NewServeMux(), func(string) { called = true })
	if err == nil {
		t.Fatal("esperava erro de Listen com a porta ocupada")
	}
	if called {
		t.Fatal("navegador foi aberto antes/depois de um Listen que falhou")
	}
}
