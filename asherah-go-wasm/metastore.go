package asherah

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// metastore is what the core's metastore imports reach: an rdbms on the application's *sql.DB, or DynamoDB. Records
// cross as EnvelopeKeyRecord JSON (the rdbms key_record column as-is).
type metastore interface {
	load(ctx context.Context, id string, created int64) ([]byte, error) // nil, nil when absent
	loadLatest(ctx context.Context, id string) ([]byte, error)
	store(ctx context.Context, id string, created int64, ekr []byte) (bool, error) // false when it already existed
	upsert(ctx context.Context, id string, created int64, ekr []byte) error
}

// SQLDialect is the SQL of a *sql.DB metastore.
type SQLDialect int

const (
	// MySQL (and MariaDB, Aurora MySQL): asherah's encryption_key table with created DATETIME/TIMESTAMP.
	MySQL SQLDialect = iota
	// Postgres: created TIMESTAMP, key_record JSON or JSONB.
	Postgres
)

type sqlStore struct {
	db      *sql.DB
	dialect SQLDialect
}

// mysqlTime is metastore_mysql.rs's epoch_to_utc_datetime: a UTC "YYYY-MM-DD HH:MM:SS" string, as go-sql-driver
// sends time.Unix(n, 0) by default, so rows match the other bindings whatever the session time zone.
func mysqlTime(created int64) string { return time.Unix(created, 0).UTC().Format(time.DateTime) }

func (s *sqlStore) row(ctx context.Context, q string, args ...any) ([]byte, error) {
	var rec string

	switch err := s.db.QueryRowContext(ctx, q, args...).Scan(&rec); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}

	return []byte(rec), nil
}

func (s *sqlStore) load(ctx context.Context, id string, created int64) ([]byte, error) {
	if s.dialect == Postgres {
		return s.row(ctx, "SELECT key_record::text FROM encryption_key WHERE id=$1 AND created=to_timestamp($2)",
			id, float64(created))
	}

	return s.row(ctx, "SELECT key_record FROM encryption_key WHERE id=? AND created=?", id, mysqlTime(created))
}

func (s *sqlStore) loadLatest(ctx context.Context, id string) ([]byte, error) {
	if s.dialect == Postgres {
		return s.row(ctx, "SELECT key_record::text FROM encryption_key WHERE id=$1 ORDER BY created DESC LIMIT 1", id)
	}

	return s.row(ctx, "SELECT key_record FROM encryption_key WHERE id=? ORDER BY created DESC LIMIT 1", id)
}

func (s *sqlStore) store(ctx context.Context, id string, created int64, ekr []byte) (bool, error) {
	var (
		res sql.Result
		err error
	)

	if s.dialect == Postgres {
		res, err = s.db.ExecContext(ctx, "INSERT INTO encryption_key(id, created, key_record) "+
			"VALUES ($1, to_timestamp($2), $3) ON CONFLICT DO NOTHING", id, float64(created), string(ekr))
	} else {
		res, err = s.db.ExecContext(ctx, "INSERT IGNORE INTO encryption_key(id, created, key_record) VALUES(?, ?, ?)",
			id, mysqlTime(created), string(ekr))
	}

	if err != nil {
		return false, err
	}

	n, err := res.RowsAffected()

	return n > 0, err
}

func (s *sqlStore) upsert(ctx context.Context, id string, created int64, ekr []byte) error {
	var err error
	if s.dialect == Postgres {
		_, err = s.db.ExecContext(ctx, "INSERT INTO encryption_key(id, created, key_record) "+
			"VALUES ($1, to_timestamp($2), $3) ON CONFLICT (id, created) DO UPDATE SET key_record = EXCLUDED.key_record",
			id, float64(created), string(ekr))
	} else {
		_, err = s.db.ExecContext(ctx, "INSERT INTO encryption_key(id, created, key_record) VALUES(?, ?, ?) "+
			"ON DUPLICATE KEY UPDATE key_record=VALUES(key_record)", id, mysqlTime(created), string(ekr))
	}

	return err
}

// dynamoStore is metastore_dynamodb.rs: items {Id S, Created N, KeyRecord M}, insert-if-absent on Id, and the
// latest key by a consistent descending query.
type dynamoStore struct {
	client *dynamodb.Client
	table  string
	region string
}

func (d *dynamoStore) load(ctx context.Context, id string, created int64) ([]byte, error) {
	out, err := d.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &d.table, ConsistentRead: aws.Bool(true),
		Key: map[string]types.AttributeValue{
			"Id": &types.AttributeValueMemberS{Value: id}, "Created": &types.AttributeValueMemberN{Value: strconv.FormatInt(created, 10)},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("DynamoDB GetItem failed for table=%s id=%s created=%d: %w", d.table, id, created, err)
	}

	return itemJSON(out.Item, id)
}

func (d *dynamoStore) loadLatest(ctx context.Context, id string) ([]byte, error) {
	out, err := d.client.Query(ctx, &dynamodb.QueryInput{
		TableName: &d.table, KeyConditionExpression: aws.String("Id = :id"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":id": &types.AttributeValueMemberS{Value: id}},
		ScanIndexForward:          aws.Bool(false), Limit: aws.Int32(1), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, fmt.Errorf("DynamoDB Query failed for table=%s id=%s: %w", d.table, id, err)
	}

	if len(out.Items) == 0 {
		return nil, nil
	}

	return itemJSON(out.Items[0], id)
}

func (d *dynamoStore) put(ctx context.Context, id string, created int64, ekr []byte, cond *string) error {
	kr, err := keyRecordAttr(ekr)
	if err != nil {
		return err
	}

	_, err = d.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &d.table, ConditionExpression: cond,
		Item: map[string]types.AttributeValue{
			"Id": &types.AttributeValueMemberS{Value: id}, "Created": &types.AttributeValueMemberN{Value: strconv.FormatInt(created, 10)},
			"KeyRecord": kr,
		},
	})

	return err
}

func (d *dynamoStore) store(ctx context.Context, id string, created int64, ekr []byte) (bool, error) {
	err := d.put(ctx, id, created, ekr, aws.String("attribute_not_exists(Id)"))

	var cond *types.ConditionalCheckFailedException

	switch {
	case errors.As(err, &cond):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("DynamoDB PutItem failed for table=%s id=%s: %w", d.table, id, err)
	}

	return true, nil
}

func (d *dynamoStore) upsert(ctx context.Context, id string, created int64, ekr []byte) error {
	if err := d.put(ctx, id, created, ekr, nil); err != nil {
		return fmt.Errorf("DynamoDB config drift guard PutItem failed for table=%s id=%s: %w", d.table, id, err)
	}

	return nil
}

// ekrJSON is EnvelopeKeyRecord's JSON; Key is base64, as in DynamoDB's KeyRecord.Key.
type ekrJSON struct {
	Revoked       *bool  `json:"Revoked,omitempty"`
	Created       int64  `json:"Created"`
	Key           string `json:"Key"`
	ParentKeyMeta *struct {
		KeyID   string `json:"KeyId"`
		Created int64  `json:"Created"`
	} `json:"ParentKeyMeta,omitempty"`
}

func keyRecordAttr(b []byte) (types.AttributeValue, error) {
	var e ekrJSON
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}

	m := map[string]types.AttributeValue{
		"Created": &types.AttributeValueMemberN{Value: strconv.FormatInt(e.Created, 10)},
		"Key":     &types.AttributeValueMemberS{Value: e.Key},
	}

	if e.Revoked != nil {
		m["Revoked"] = &types.AttributeValueMemberBOOL{Value: *e.Revoked}
	}

	if p := e.ParentKeyMeta; p != nil {
		m["ParentKeyMeta"] = &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{
			"KeyId": &types.AttributeValueMemberS{Value: p.KeyID}, "Created": &types.AttributeValueMemberN{Value: strconv.FormatInt(p.Created, 10)},
		}}
	}

	return &types.AttributeValueMemberM{Value: m}, nil
}

// itemJSON is metastore_dynamodb.rs's decode_key_record, to EnvelopeKeyRecord JSON.
func itemJSON(item map[string]types.AttributeValue, id string) ([]byte, error) {
	if item == nil {
		return nil, nil
	}

	kr, ok := item["KeyRecord"].(*types.AttributeValueMemberM)
	if !ok {
		return nil, fmt.Errorf("DynamoDB item for id=%s has no KeyRecord map (schema corruption)", id)
	}

	num := func(m map[string]types.AttributeValue, k, where string) (int64, error) {
		n, ok := m[k].(*types.AttributeValueMemberN)
		if !ok {
			return 0, fmt.Errorf("missing %s in %s", k, where)
		}

		return strconv.ParseInt(n.Value, 10, 64)
	}

	var e ekrJSON

	created, err := num(kr.Value, "Created", "KeyRecord")
	if err != nil {
		return nil, err
	}

	e.Created = created

	key, ok := kr.Value["Key"].(*types.AttributeValueMemberS)
	if !ok {
		return nil, errors.New("missing Key in KeyRecord")
	}

	if _, err := base64.StdEncoding.DecodeString(key.Value); err != nil {
		return nil, errors.New("KeyRecord.Key is not valid base64")
	}

	e.Key = key.Value

	if rv, ok := kr.Value["Revoked"].(*types.AttributeValueMemberBOOL); ok && rv.Value {
		e.Revoked = aws.Bool(true)
	}

	if pk, ok := kr.Value["ParentKeyMeta"].(*types.AttributeValueMemberM); ok {
		kid, ok := pk.Value["KeyId"].(*types.AttributeValueMemberS)
		if !ok {
			return nil, errors.New("missing KeyId in ParentKeyMeta")
		}

		c, err := num(pk.Value, "Created", "ParentKeyMeta")
		if err != nil {
			return nil, err
		}

		e.ParentKeyMeta = &struct {
			KeyID   string `json:"KeyId"`
			Created int64  `json:"Created"`
		}{kid.Value, c}
	}

	return json.Marshal(e)
}

// dialectOf picks the dialect from a ConnectionString or SQLMetastoreDBType when the caller gave none.
func dialectOf(conn, hint string) SQLDialect {
	if strings.HasPrefix(conn, "postgres://") || strings.HasPrefix(conn, "postgresql://") ||
		strings.EqualFold(hint, "postgres") || strings.EqualFold(hint, "postgresql") {
		return Postgres
	}

	return MySQL
}

// memStore is Metastore "memory", shared by every core instance (a per-instance store would lose keys between them).
type memStore struct {
	mu   sync.RWMutex
	recs map[string]map[int64][]byte
}

func (s *memStore) load(_ context.Context, id string, created int64) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.recs[id][created], nil
}

func (s *memStore) loadLatest(_ context.Context, id string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var (
		latest int64
		rec    []byte
	)

	for c, r := range s.recs[id] {
		if rec == nil || c > latest {
			latest, rec = c, r
		}
	}

	return rec, nil
}

func (s *memStore) put(id string, created int64, ekr []byte, replace bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.recs == nil {
		s.recs = map[string]map[int64][]byte{}
	}

	if s.recs[id] == nil {
		s.recs[id] = map[int64][]byte{}
	}

	if _, ok := s.recs[id][created]; ok && !replace {
		return false
	}

	s.recs[id][created] = ekr

	return true
}

func (s *memStore) store(_ context.Context, id string, created int64, ekr []byte) (bool, error) {
	return s.put(id, created, ekr, false), nil
}

func (s *memStore) upsert(_ context.Context, id string, created int64, ekr []byte) error {
	s.put(id, created, ekr, true)

	return nil
}
