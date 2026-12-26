package store

import (
	"time"
)

// GetSeenHosts returns the set of candidate hostnames/host:ports that have already
// been observed (probed or present) in earlier persisted scans of this target.
// Used to suppress Round-2+ "backfill NEW_ASSET" alerts caused by passive source
// flapping or pre-persist filtering flaps: a host we already looked at and chose
// not to store is not a newly appeared asset next round.
func (s *Store) GetSeenHosts(targetID int64) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT host FROM seen_hosts WHERE target_id = ?`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		if h != "" {
			out[h] = true
		}
	}
	return out, rows.Err()
}

// MarkHostsSeen records candidate hosts as seen for this target (idempotent).
func (s *Store) MarkHostsSeen(targetID int64, hosts []string, now time.Time) error {
	if targetID <= 0 || len(hosts) == 0 {
		return nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO seen_hosts (target_id, host, first_seen_at) VALUES (?, ?, ?) ON CONFLICT(target_id, host) DO NOTHING`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	ts := dbTimeOrNow(now)
	seenBatch := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h == "" || seenBatch[h] {
			continue
		}
		seenBatch[h] = true
		if _, err := stmt.Exec(targetID, h, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}
