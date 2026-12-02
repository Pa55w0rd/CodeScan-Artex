package fixture

import (
	"database/sql"
	"net/http"
)

func SafeLookup(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	return db.Query("SELECT name FROM users WHERE name=$1", r.URL.Query().Get("name"))
}
