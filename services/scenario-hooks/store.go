package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// schema is the runner's one table: every call it accepted, kept before the step runs and completed
// with the answer before the answer is sent.
//
// ponytail: applied at start (CREATE ... IF NOT EXISTS), as the verification service does; a
// migration Job with its own principal once the table changes.
const schema = `
CREATE TABLE IF NOT EXISTS hook_request (
  request_id  text PRIMARY KEY,
  digest      text NOT NULL,
  scenario_id text NOT NULL,
  generation  bigint NOT NULL,
  step        text NOT NULL,
  operator    text NOT NULL,
  subject     text NOT NULL,
  state       text NOT NULL CHECK (state IN ('running','done')),
  status      integer,
  response    jsonb,
  created_at  timestamptz NOT NULL,
  finished_at timestamptz
)`

var (
	errDigestMismatch = errors.New("request id reused with another request")
	errStale          = errors.New("generation older than the newest seen")
	errInFlight       = errors.New("request id already running or interrupted")
)

// call is one accepted request, as the ledger keeps it.
type call struct {
	requestID, digest, scenarioID, step, operator, subject string
	generation                                             int64
}

// recorded is the answer kept for a request id.
type recorded struct {
	status int
	body   []byte
}

// ledger records calls. begin returns the kept answer of a request already done, errDigestMismatch
// when the id names another request, errInFlight when it is still running (or was interrupted, which
// needs a recovery reset), errStale when a newer generation was seen; otherwise it records the call
// as running and returns nil.
type ledger interface {
	begin(ctx context.Context, c call, now time.Time) (*recorded, error)
	finish(ctx context.Context, requestID string, status int, body []byte, now time.Time) error
	ping(ctx context.Context) error
}

type pgLedger struct{ db *pgxpool.Pool }

func (l pgLedger) migrate(ctx context.Context) error {
	_, err := l.db.Exec(ctx, schema)
	return err
}

func (l pgLedger) ping(ctx context.Context) error { return l.db.Ping(ctx) }

// lockKey serialises begin across connections (and replicas, though one runs).
const lockKey = 0x5ce4a710

func (l pgLedger) begin(ctx context.Context, c call, now time.Time) (*recorded, error) {
	tx, err := l.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return nil, err
	}
	var digest, state string
	var status *int
	var body []byte
	err = tx.QueryRow(ctx, `SELECT digest, state, status, response FROM hook_request WHERE request_id=$1`, c.requestID).
		Scan(&digest, &state, &status, &body)
	switch {
	case err == nil:
		if digest != c.digest {
			return nil, errDigestMismatch
		}
		if state != "done" || status == nil {
			return nil, errInFlight
		}
		return &recorded{status: *status, body: body}, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	var newest int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(generation), 0) FROM hook_request`).Scan(&newest); err != nil {
		return nil, err
	}
	if c.generation < newest {
		return nil, errStale
	}
	if _, err := tx.Exec(ctx, `INSERT INTO hook_request
	  (request_id, digest, scenario_id, generation, step, operator, subject, state, created_at)
	  VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8)`,
		c.requestID, c.digest, c.scenarioID, c.generation, c.step, c.operator, c.subject, now.UTC()); err != nil {
		return nil, err
	}
	return nil, tx.Commit(ctx)
}

func (l pgLedger) finish(ctx context.Context, requestID string, status int, body []byte, now time.Time) error {
	tag, err := l.db.Exec(ctx, `UPDATE hook_request SET state='done', status=$2, response=$3, finished_at=$4
	  WHERE request_id=$1 AND state='running'`, requestID, status, body, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("hook_request: no running row to finish")
	}
	return nil
}
