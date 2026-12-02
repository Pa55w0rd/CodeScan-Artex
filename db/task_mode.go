package db

import "context"

func (d *DB) TaskMode(ctx context.Context, taskID int64) (string, error) {
	var mode string
	err := d.QueryRowContext(ctx, `SELECT task_mode FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode)
	return mode, err
}

func (s *ExplorationStore) TaskMode(ctx context.Context, taskID int64) (string, error) {
	if err := s.auditOwnership(ctx, taskID, 0); err != nil {
		return "", err
	}
	return s.db.TaskMode(ctx, taskID)
}
