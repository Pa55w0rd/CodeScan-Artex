package fixture

import (
	"database/sql"
	"fmt"
	"net/http"
)

func Lookup(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT name FROM users WHERE name='%s'", r.URL.Query().Get("name")))
}
