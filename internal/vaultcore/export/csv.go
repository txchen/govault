package export

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
)

// ErrNotBitwardenCSV means the data is not a Bitwarden CSV export.
var ErrNotBitwardenCSV = errors.New("The file is not a Bitwarden CSV export.")

// ReadCSV reads bw's CSV export into a Vault, as written by
// `gv export --format csv` and Bitwarden's export. Folders get synthetic
// IDs by name, and items get row IDs for error messages; the import plan
// matches folders by name and items by type, name and username.
func ReadCSV(data []byte) (*Vault, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, ErrNotBitwardenCSV
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))] = i
	}
	get := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return row[i]
		}
		return ""
	}
	if _, ok := col["name"]; !ok {
		return nil, ErrNotBitwardenCSV
	}
	v := &Vault{}
	folderIDs := map[string]string{}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for n, row := range rows[1:] {
		it := Item{ID: fmt.Sprintf("row %d", n+2), Name: get(row, "name"), Notes: str(get(row, "notes")), Favorite: get(row, "favorite") == "1"}
		it.Reprompt, _ = strconv.Atoi(get(row, "reprompt"))
		if t, err := time.Parse(time.RFC3339Nano, get(row, "archivedDate")); err == nil {
			it.ArchivedDate = &t
		}
		if folder := get(row, "folder"); folder != "" {
			id, ok := folderIDs[folder]
			if !ok {
				id = fmt.Sprintf("csv-folder-%d", len(folderIDs))
				folderIDs[folder] = id
				v.Folders = append(v.Folders, Folder{ID: id, Name: folder})
			}
			it.FolderID = &id
		}
		if fields := get(row, "fields"); fields != "" {
			for _, line := range strings.Split(fields, "\n") {
				name, value, _ := strings.Cut(line, ": ")
				it.Fields = append(it.Fields, Field{Name: str(name), Value: str(value)})
			}
		}
		switch get(row, "type") {
		case "note":
			it.Type, it.SecureNote = api.CipherTypeSecureNote, &SecureNote{}
		default:
			it.Type = api.CipherTypeLogin
			l := &Login{Username: str(get(row, "login_username")), Password: str(get(row, "login_password")), TOTP: str(get(row, "login_totp"))}
			for _, u := range strings.Split(get(row, "login_uri"), ",") {
				if u = strings.TrimSpace(u); u != "" {
					l.URIs = append(l.URIs, URI{URI: str(u)})
				}
			}
			it.Login = l
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}
