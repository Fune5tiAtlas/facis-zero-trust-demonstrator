package acquire

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SweepOrphans deletes the KV values under KVPrefix that were created more than OrphanAge ago,
// longer than any activation transaction can stay open (D10), and that no token can use any more:
// their token_id has no upstream_token row (an orphan), or its row is neither active nor renewing
// and has not changed for OrphanAge, longer than any substitution that read it as live can still be
// reading the value (a token retired by its renewal or by rotation, or failed). Age is checked
// first; the row is then checked under the token's advisory lock in READ COMMITTED and the value
// deleted, all versions and metadata, before the lock is released (deleteIfUnused), so an activation
// that committed after the sweep first looked keeps its value. The row itself stays, for the audit
// trail. It returns how many it deleted; an error names the operation and the path, never a value.
func (a *Acquirer) SweepOrphans(ctx context.Context) (int, error) {
	names, err := a.Secrets.List(ctx, a.kvPrefix())
	if err != nil {
		return 0, fmt.Errorf("list %s: %w", a.kvPrefix(), err)
	}
	deleted := 0
	for _, id := range names {
		if !uuidPattern.MatchString(id) {
			continue // a sub-folder or a name that is not ours
		}
		path := a.kvPrefix() + "/" + id
		created, err := a.Secrets.CreatedTime(ctx, path)
		if errors.Is(err, transit.ErrNotFound) {
			continue
		}
		if err != nil {
			return deleted, fmt.Errorf("%s: %w", path, err)
		}
		if a.now().Sub(created) <= OrphanAge {
			continue
		}
		if a.sweepPause != nil {
			a.sweepPause(id)
		}
		gone, orphan, err := a.deleteIfUnused(ctx, id, path, a.now().Add(-OrphanAge))
		if err != nil {
			return deleted, fmt.Errorf("%s: %w", path, err)
		}
		if !gone {
			continue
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
