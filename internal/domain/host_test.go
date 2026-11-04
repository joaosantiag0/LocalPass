package domain

import "testing"

func TestHost(t *testing.T) {
	if Host("https://www.GitHub.com/login") != "github.com" {
		t.Fatal(Host("https://www.GitHub.com/login"))
	}
	if Key("https://github.com", "x") != "github.com" {
		t.Fatal()
	}
}
