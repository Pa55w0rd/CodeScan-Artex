package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// AddIntentFact makes exact retries idempotent under the intent's row lock.
// Different evidence, anchors, intents, or tasks remain distinct observations.
func (s *ExplorationStore) AddIntentFact(intent int64, payload map[string]any, origin string, anchors []int64) (int64, bool, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, false, err
	}
	anchors = slices.Clone(anchors)
	slices.Sort(anchors)
	anchors = slices.Compact(anchors)
	if anchors == nil {
		anchors = []int64{}
	}
	anchorJSON, _ := json.Marshal(anchors)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var intentID int64
	if err = tx.QueryRow(`SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, intent, s.expID).Scan(&intentID); err != nil {
		return 0, false, fmt.Errorf("intent_id 必须是本任务的意图：%w", err)
	}
	var id int64
	err = tx.QueryRow(`SELECT n.id FROM exploration_nodes n JOIN exploration_edges e ON e.dst_id=n.id
WHERE n.exploration_id=$1 AND n.kind='fact' AND n.state='confirmed' AND n.payload=$3::jsonb
AND e.exploration_id=$1 AND e.src_id=$2 AND e.rel='yields'
AND to_jsonb(ARRAY(SELECT a.asset_id FROM exploration_anchors a WHERE a.node_id=n.id ORDER BY a.asset_id))=$4::jsonb
ORDER BY n.id LIMIT 1`, s.expID, intent, string(jsonbClean(raw)), string(anchorJSON)).Scan(&id)
	if err == nil {
		return id, false, tx.Commit()
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}
	if err = tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES ($1,'fact',$2,5,'confirmed',$3) RETURNING id`, s.expID, string(jsonbClean(raw)), origin).Scan(&id); err != nil {
		return 0, false, err
	}
	for _, asset := range anchors {
		if _, err = tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES ($1,$2)`, id, asset); err != nil {
			return 0, false, err
		}
	}
	if _, err = tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,'yields',$3)`, s.expID, intent, id); err != nil {
		return 0, false, err
	}
	return id, true, tx.Commit()
}

func (s *ExplorationStore) WorkerRunCheckpoint(intent int64) (json.RawMessage, error) {
	var raw []byte
	err := s.db.QueryRow(`SELECT metadata->'run_checkpoint' FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind='result' ORDER BY id DESC LIMIT 1`, s.expID, intent).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return raw, err
}
