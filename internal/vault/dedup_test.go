package vault

import "testing"

func TestDedupAccounts(t *testing.T) {
	in := []SiteAccount{
		{Label: "a", Username: "Dev", Password: "1", Notes: "velha"},
		{Label: "b", Username: "dev", Password: "1", TOTP: "SECRET"},
		{Label: "c", Username: "dev", Password: "outra"},
		{Label: "sem", Username: "", Password: "x"},
		{Label: "sem", Username: "", Password: "x"},
	}
	out, removed := DedupAccounts(in)
	if removed != 2 {
		t.Fatalf("removed %d", removed)
	}
	if len(out) != 3 {
		t.Fatalf("len %d", len(out))
	}
	if out[0].TOTP != "SECRET" || out[0].Notes != "velha" {
		t.Fatalf("merged %+v", out[0])
	}
}
