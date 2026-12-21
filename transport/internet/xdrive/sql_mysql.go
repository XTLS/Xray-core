package xdrive

import (
	"database/sql"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
)

var mysqlDialect = sqlDialect{
	address: mysqlAddress,
	open:    openMySQL,
	missingTable: func(err error) bool {
		var e *mysql.MySQLError
		return errors.As(err, &e) && e.Number == 1146
	},
	createTable: `CREATE TABLE IF NOT EXISTS xdrive_objects (
    folder VARBINARY(128) NOT NULL,
    dir VARBINARY(128) NOT NULL,
    name VARBINARY(128) NOT NULL,
    payload LONGBLOB NOT NULL,
    PRIMARY KEY (folder, dir, name)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC`,
	upsert: `INSERT INTO xdrive_objects (folder,dir,name,payload) VALUES (?,?,?,?)
 ON DUPLICATE KEY UPDATE payload=VALUES(payload)`,
}

func mysqlAddress(endpoint string) (string, error) {
	host, port := endpoint, "3306"
	if strings.HasPrefix(endpoint, "[") && strings.HasSuffix(endpoint, "]") {
		host = endpoint[1 : len(endpoint)-1]
		if net.ParseIP(host) == nil {
			return "", errors.New("invalid mysql IP literal")
		}
	} else if strings.Contains(endpoint, ":") && net.ParseIP(endpoint) == nil {
		var err error
		host, port, err = net.SplitHostPort(endpoint)
		if err != nil {
			return "", errors.New("invalid mysql endpoint; use host or host:port")
		}
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || host == "" || strings.ContainsAny(host, " \t\r\n/@?#[]\\\x00") {
		return "", errors.New("invalid mysql host or port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), nil
}

func openMySQL(n *SQLConfig, secrets []string) (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.Addr = n.Endpoint
	cfg.User, cfg.Passwd = secrets[0], secrets[1]
	cfg.DBName = n.Name
	cfg.TLSConfig = strconv.FormatBool(n.GetTls())
	if err := cfg.Apply(mysql.Charset("utf8mb4", "utf8mb4_bin")); err != nil {
		return nil, err
	}
	cfg.AllowCleartextPasswords = false
	cfg.AllowFallbackToPlaintext = false
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = 10 * time.Second
	cfg.WriteTimeout = 10 * time.Second
	cfg.MultiStatements = false
	cfg.AllowAllFiles = false
	cfg.Logger = &mysql.NopLogger{}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(connector), nil
}
