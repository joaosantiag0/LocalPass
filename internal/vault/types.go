package vault

import "time"

type ItemType string

const (
	TypePassword ItemType = "password"
	TypeNote     ItemType = "note"
	TypeTOTP     ItemType = "totp"
	TypeSite     ItemType = "site"
)

type PasswordPayload struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
	Notes    string `json:"notes"`
}

type NotePayload struct {
	Body string `json:"body"`
}

type TOTPPayload struct {
	Secret string `json:"secret"`
}

type SiteAccount struct {
	Label    string `json:"label"`
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
	Notes    string `json:"notes"`
}

type SitePayload struct {
	Domain   string        `json:"domain"`
	URL      string        `json:"url"`
	Notes    string        `json:"notes"`
	Accounts []SiteAccount `json:"accounts"`
}

type Item struct {
	ID        string           `json:"id"`
	Type      ItemType         `json:"type"`
	Title     string           `json:"title"`
	Password  *PasswordPayload `json:"password,omitempty"`
	Note      *NotePayload     `json:"note,omitempty"`
	TOTP      *TOTPPayload     `json:"totp,omitempty"`
	Site      *SitePayload     `json:"site,omitempty"`
	UpdatedAt time.Time        `json:"updatedAt"`
}

type ItemSummary struct {
	ID        string    `json:"id"`
	Type      ItemType  `json:"type"`
	Title     string    `json:"title"`
	HasTOTP   bool      `json:"hasTotp"`
	UpdatedAt time.Time `json:"updatedAt"`
}
