package acquire

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SweepOrphans deletes the KV values under KVPrefix that no token can use any more: their token_id
// has no upstream_token row (an orphan), or its row is neither active nor renewing (a token retired
// by its renewal or by rotation, or failed; both states are terminal). A value goes only once this
// process's sweeps have found it so for longer than OrphanAge, measured by this process's own
// clock between two sweeps, never by comparing its clock with a time the database or OpenBao wrote
// (D10). OrphanAge is longer than any activation can take between writing its value and committing
// its row, and longer than any substitution that read the row as live can still be reading the
// value. At the deletion the row is checked again under the token's advisory lock (deleteIfUnused),
// so an activation that committed meanwhile keeps its value. Deletion is of all versions and the
// metadata; the row stays, for the audit trail. The first sweep of a process only records what it
// finds. It returns how many values it deleted; an error names the operation and the path, never a
// value.
func (a *Acquirer) SweepOrphans(ctx context.Context) (int, error) {
	a.sweepMu.Lock()
	defer a.sweepMu.Unlock()
	names, err := a.Secrets.List(ctx, a.kvPrefix())
	if err != nil {
		return 0, fmt.Errorf("list %s: %w", a.kvPrefix(), err)
	}
	var ids []string
	for _, id := range names {
		if uuidPattern.MatchString(id) { // else a sub-folder or a name that is not ours
			ids = append(ids, id)
		}
	}
	rows, err := a.DB.Query(ctx, `SELECT token_id::text FROM upstream_token
		WHERE token_id = ANY($1::uuid[]) AND state IN ('active', 'renewing')`, ids)
	if err != nil {
		return 0, fmt.Errorf("live rows: %w", err)
	}
	live, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("live rows: %w", err)
	}
	isLive := make(map[string]bool, len(live))
	for _, id := range live {
		isLive[id] = true
	}
	now := a.now()
	seen := make(map[string]time.Time, len(ids)) // what this sweep keeps in mind; a vanished value is forgotten
	defer func() { a.seen = seen }()
	deleted := 0
	for i, id := range ids {
		first, ok := a.seen[id]
		switch {
		case isLive[id]:
			continue
		case !ok:
			seen[id] = now
			continue
		case now.Sub(first) <= OrphanAge:
			seen[id] = first
			continue
		}
		if a.sweepPause != nil {
			a.sweepPause(id)
		}
		path := a.kvPrefix() + "/" + id
		gone, orphan, err := a.deleteIfUnused(ctx, id, path, false)
		if err != nil {
			for _, rest := range ids[i:] { // what was not reached stays in mind
				if t, ok := a.seen[rest]; ok && !isLive[rest] {
					seen[rest] = t
				}
			}
			return deleted, fmt.Errorf("%s: %w", path, err)
		}
		if !gone {
			continue // live after all: its row committed meanwhile
		}
		deleted++
		if !orphan {
			continue // a retired or failed token's value: its row already tells its end
		}
		if _, err := a.DB.Exec(ctx, auditSQL, "upstream.orphan_deleted", nil, nil, nil, id, CodeOrphan, nil); err != nil {
			a.log().ErrorContext(ctx, "audit row not written", "token_id", id, "reason_code", CodeOrphan)
		}
		a.log().InfoContext(ctx, "orphaned upstream token value deleted", "token_id", id)
	}
	return deleted, nil
}
