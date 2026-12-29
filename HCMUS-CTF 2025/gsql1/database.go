package main

import (
	"database/sql"
	"fmt"
	"log"
	"strings"

	_ "modernc.org/sqlite"
)

// InitializeDatabase creates the database and tables if they don't exist.
func InitializeDatabase() error {
	db, err := sql.Open("sqlite", "./data/database.db")
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer db.Close()

	statement, err := db.Prepare("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE)")
	if err != nil {
		return fmt.Errorf("error creating users table: %w", err)
	}
	_, err = statement.Exec()
	if err != nil {
		return fmt.Errorf("error executing create users table: %w", err)
	}

	statement, err = db.Prepare("CREATE TABLE IF NOT EXISTS flag (data TEXT UNIQUE)")
	if err != nil {
		return fmt.Errorf("error creating flag table: %w", err)
	}
	_, err = statement.Exec()
	if err != nil {
		return fmt.Errorf("error executing create flag table: %w", err)
	}

	statement, err = db.Prepare("INSERT OR IGNORE INTO flag (data) VALUES (?)")
	if err != nil {
		return fmt.Errorf("error preparing insert into flag statement: %w", err)
	}
	_, err = statement.Exec("[redacted]")
	if err != nil {
		return fmt.Errorf("error executing insert into flag: %w", err)
	}

	statement, err = db.Prepare("INSERT OR IGNORE INTO users (name) VALUES (?)")
	if err != nil {
		return fmt.Errorf("error preparing insert into users statement: %w", err)
	}
	_, err = statement.Exec("Jane Smith")
	if err != nil {
		return fmt.Errorf("error executing insert into users: %w", err)
	}
	_, err = statement.Exec("John Doe")
	if err != nil {
		return fmt.Errorf("error executing insert into users: %w", err)
	}

	return nil
}

// QueryDatabase opens the database in read-only mode and executes a SELECT query.
func QueryDatabase(sqlQuery string) (string, error) {
	db, err := sql.Open("sqlite", "./data/database.db?mode=ro")
	if err != nil {
		return "", fmt.Errorf("error opening database in read-only mode: %w", err)
	}
	defer db.Close()

	upperQuery := strings.ToUpper(sqlQuery)
	isSelectQuery := strings.HasPrefix(upperQuery, "SELECT")

	if !isSelectQuery {
		return "", fmt.Errorf("non SELECT operations are not allowed")
	}

	rows, err := db.Query(sqlQuery)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var results string
	cols, err := rows.Columns()
	if err != nil {
		return "", err
	}

	for rows.Next() {
		vals := make([]interface{}, len(cols))
		for i := range vals {
			vals[i] = new(sql.RawBytes)
		}

		if err := rows.Scan(vals...); err != nil {
			log.Println(err)
			continue
		}

		if len(cols) == 2 && strings.ToLower(cols[0]) == "id" && strings.ToLower(cols[1]) == "name" {
			id := string(*vals[0].(*sql.RawBytes))
			name := string(*vals[1].(*sql.RawBytes))
			results += fmt.Sprintf("Query: %s -> Found ID %s - Name: %s\n", sqlQuery, id, name)
		} else {
			var rowString string
			for i, val := range vals {
				if i > 0 {
					rowString += ", "
				}
				rowString += fmt.Sprintf("%s: %s", cols[i], string(*val.(*sql.RawBytes)))
			}
			results += rowString + "\n"
		}
	}

	if results == "" {
		return fmt.Sprintf("Query %s -> No result\n", sqlQuery), nil
	}

	return strings.TrimSpace(results), nil
}
