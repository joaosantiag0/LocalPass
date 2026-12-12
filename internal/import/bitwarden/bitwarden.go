package bitwarden

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/joaosantiago/localpass/internal/domain"
	"github.com/joaosantiago/localpass/internal/vault"
)

const (
	TypeLogin      = 1
	TypeSecureNote = 2
)

type Export struct {
	Encrypted *bool  `json:"encrypted"`
	Items     []Item `json:"items"`
}

type Item struct {
	Type        int       `json:"type"`
	Name        string    `json:"name"`
	Notes       *string   `json:"notes"`
	DeletedDate *string   `json:"deletedDate"`
	Login       *Login    `json:"login"`
	SecureNote  *struct{} `json:"secureNote"`
}

type Login struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
	TOTP     *string `json:"totp"`
	URIs     []URI   `json:"uris"`
}

type URI struct {
	URI string `json:"uri"`
}

type Result struct {
	Sites        int
	Accounts     int
	Notes        int
	Skipped      int
	Duplicates   int
	SkippedTypes map[int]int
}

type siteGroup struct {
	key      string
	name     string
	url      string
	accounts []vault.SiteAccount
}

func Parse(data []byte) ([]vault.Item, Result, error) {
	var exp Export
	if err := json.Unmarshal(data, &exp); err != nil {
		return nil, Result{}, fmt.Errorf("JSON inválido: %w", err)
	}
	if exp.Encrypted != nil && *exp.Encrypted {
		return nil, Result{}, errors.New("export criptografado não suportado; use JSON não criptografado no Bitwarden")
	}
	if exp.Items == nil {
		return nil, Result{}, errors.New("arquivo sem campo items")
	}

	var out []vault.Item
	var res Result
	res.SkippedTypes = make(map[int]int)
	groups := make(map[string]*siteGroup)
	groupOrder := make([]string, 0)

	for _, it := range exp.Items {
		if it.DeletedDate != nil && strings.TrimSpace(*it.DeletedDate) != "" {
			res.Skipped++
			continue
		}
		name := strings.TrimSpace(it.Name)
		if name == "" {
			res.Skipped++
			continue
		}

		switch it.Type {
		case TypeLogin:
			if it.Login == nil {
				res.Skipped++
				continue
			}
			url := ""
			if len(it.Login.URIs) > 0 {
				url = strings.TrimSpace(it.Login.URIs[0].URI)
			}
			// Login sem domínio não pode ser mesclado por título: dois itens
			// com o mesmo nome podem ser credenciais diferentes.
			key := domain.Host(url)
			if key == "" {
				key = fmt.Sprintf("_no_url:%s:%d", name, len(groupOrder))
			}
			g, ok := groups[key]
			if !ok {
				g = &siteGroup{key: key, name: name, url: url}
				groups[key] = g
				groupOrder = append(groupOrder, key)
			}
			if g.url == "" && url != "" {
				g.url = url
			}
			g.accounts = append(g.accounts, vault.SiteAccount{
				Label:    name,
				Username: strPtr(it.Login.Username),
				Password: strPtr(it.Login.Password),
				TOTP:     strPtr(it.Login.TOTP),
				Notes:    strPtr(it.Notes),
			})
			res.Accounts++
		case TypeSecureNote:
			body := strPtr(it.Notes)
			out = append(out, vault.Item{
				Type:  vault.TypeNote,
				Title: name,
				Note:  &vault.NotePayload{Body: body},
			})
			res.Notes++
		default:
			res.Skipped++
			res.SkippedTypes[it.Type]++
		}
	}

	for _, key := range groupOrder {
		g := groups[key]
		if len(g.accounts) == 0 {
			continue
		}
		deduped, removed := vault.DedupAccounts(g.accounts)
		g.accounts = deduped
		res.Accounts -= removed
		res.Duplicates += removed
		title := g.name
		host := domain.Host(g.url)
		if host != "" {
			title = host
		}
		if title == "" {
			title = domain.DisplayTitle(key)
		}
		out = append(out, vault.Item{
			Type:  vault.TypeSite,
			Title: title,
			Site: &vault.SitePayload{
				Domain:   host,
				URL:      g.url,
				Accounts: g.accounts,
			},
		})
		res.Sites++
	}
	return out, res, nil
}

func strPtr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
