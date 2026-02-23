package agent

import (
	"database/sql"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Agent represents a registered agent record.
type Agent struct {
	ID        string
	OS        string
	Hostname  string
	PublicKey string
	LastSeen  time.Time
	Status    string
}

// Command represents a queued command for an agent.
type Command struct {
	ID        int64
	AgentID   string
	Type      string
	Args      string
	Status    string
	CreatedAt time.Time
}

// DB wraps the SQLite connection and provides CRUD operations.
type DB struct {
	conn *sql.DB
}

// InitDB opens the SQLite file and creates tables if they do not exist.
func InitDB(path string) (*DB, error) {
	conn, err := sql.Open("sqlite3", path+"?_journal_mode=WAL&_parse_time=true")
	if err != nil {
		return nil, err
	}

	schema := `
	CREATE TABLE IF NOT EXISTS agents (
		id TEXT PRIMARY KEY,
		os TEXT NOT NULL,
		hostname TEXT NOT NULL,
		public_key TEXT,
		private_key TEXT,
		last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		status TEXT DEFAULT 'active'
	);
	CREATE TABLE IF NOT EXISTS commands (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT NOT NULL,
		type TEXT NOT NULL,
		args TEXT DEFAULT '',
		status TEXT DEFAULT 'pending',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(agent_id) REFERENCES agents(id)
	);
	CREATE TABLE IF NOT EXISTS sessions (
		agent_id TEXT PRIMARY KEY,
		active INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(agent_id) REFERENCES agents(id)
	);
	CREATE TABLE IF NOT EXISTS encrypted_files (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT NOT NULL,
		file_path TEXT NOT NULL,
		encrypted_key TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(agent_id) REFERENCES agents(id)
	);
	`
	if _, err := conn.Exec(schema); err != nil {
		return nil, err
	}

	return &DB{conn: conn}, nil
}

// Close closes the database connection.
func (db *DB) Close() error {
	return db.conn.Close()
}

// RegisterAgent inserts or updates an agent record.
// Returns the public key PEM assigned to this agent.
func (db *DB) RegisterAgent(id, osName, hostname, pubKey, privKey string) error {
	_, err := db.conn.Exec(`
		INSERT INTO agents (id, os, hostname, public_key, private_key, last_seen, status)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 'active')
		ON CONFLICT(id) DO UPDATE SET
			os = excluded.os,
			hostname = excluded.hostname,
			last_seen = CURRENT_TIMESTAMP,
			status = 'active'
	`, id, osName, hostname, pubKey, privKey)
	return err
}

// UpdateLastSeen refreshes the agent heartbeat timestamp.
func (db *DB) UpdateLastSeen(id string) error {
	_, err := db.conn.Exec(`UPDATE agents SET last_seen = CURRENT_TIMESTAMP, status = 'active' WHERE id = ?`, id)
	return err
}

// ListAgents returns all agents.
func (db *DB) ListAgents() ([]Agent, error) {
	rows, err := db.conn.Query(`SELECT id, os, hostname, COALESCE(public_key,''), last_seen, status FROM agents ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []Agent
	for rows.Next() {
		var a Agent
		if err := rows.Scan(&a.ID, &a.OS, &a.Hostname, &a.PublicKey, &a.LastSeen, &a.Status); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, nil
}

// GetAgent returns a specific agent by ID.
func (db *DB) GetAgent(id string) (*Agent, error) {
	var a Agent
	err := db.conn.QueryRow(`SELECT id, os, hostname, COALESCE(public_key,''), last_seen, status FROM agents WHERE id = ?`, id).
		Scan(&a.ID, &a.OS, &a.Hostname, &a.PublicKey, &a.LastSeen, &a.Status)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// QueueCommand inserts a pending command for an agent.
func (db *DB) QueueCommand(agentID, cmdType, args string) (int64, error) {
	res, err := db.conn.Exec(`INSERT INTO commands (agent_id, type, args) VALUES (?, ?, ?)`, agentID, cmdType, args)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FetchPendingCommands retrieves and marks as 'sent' all pending commands for an agent.
func (db *DB) FetchPendingCommands(agentID string) ([]Command, error) {
	rows, err := db.conn.Query(`SELECT id, agent_id, type, args, status, created_at FROM commands WHERE agent_id = ? AND status = 'pending' ORDER BY id ASC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cmds []Command
	for rows.Next() {
		var c Command
		var ca string
		if err := rows.Scan(&c.ID, &c.AgentID, &c.Type, &c.Args, &c.Status, &ca); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", ca)
		cmds = append(cmds, c)
	}

	// Mark as sent
	for _, c := range cmds {
		db.conn.Exec(`UPDATE commands SET status = 'sent' WHERE id = ?`, c.ID)
	}

	return cmds, nil
}

// PruneStaleAgents marks agents that haven't checked in within the given duration as 'dead'.
func (db *DB) PruneStaleAgents(timeout time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-timeout).Format("2006-01-02 15:04:05")
	res, err := db.conn.Exec(`UPDATE agents SET status = 'dead' WHERE last_seen < ? AND status = 'active'`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetSession sets the shell session state for an agent.
func (db *DB) SetSession(agentID string, active bool) error {
	activeInt := 0
	if active {
		activeInt = 1
	}
	_, err := db.conn.Exec(`
		INSERT INTO sessions (agent_id, active, created_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(agent_id) DO UPDATE SET active = excluded.active
	`, agentID, activeInt)
	return err
}

// SaveEncryptedKey stores an encrypted AES key for a specific file on an agent.
func (db *DB) SaveEncryptedKey(agentID, filePath, encryptedKey string) error {
	_, err := db.conn.Exec(`INSERT INTO encrypted_files (agent_id, file_path, encrypted_key) VALUES (?, ?, ?)`, agentID, filePath, encryptedKey)
	return err
}

// DeleteAgent removes an agent and all associated records from the database.
func (db *DB) DeleteAgent(id string) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}

	// Delete from all tables that reference agent_id
	tables := []string{"commands", "sessions", "encrypted_files"}
	for _, table := range tables {
		if _, err := tx.Exec("DELETE FROM "+table+" WHERE agent_id = ?", id); err != nil {
			tx.Rollback()
			return err
		}
	}

	// Finally delete the agent itself
	if _, err := tx.Exec("DELETE FROM agents WHERE id = ?", id); err != nil {
		tx.Rollback()
		return err
	}

	return tx.Commit()
}
