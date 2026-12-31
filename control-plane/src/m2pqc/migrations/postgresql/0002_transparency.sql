CREATE TABLE transparency_leaves (
    log_id TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    leaf_hash TEXT NOT NULL,
    event_json TEXT NOT NULL,
    PRIMARY KEY(log_id, leaf_index),
    UNIQUE(log_id, leaf_hash)
);

CREATE TABLE transparency_checkpoints (
    log_id TEXT NOT NULL,
    tree_size INTEGER NOT NULL,
    root_hash TEXT NOT NULL,
    checkpoint_json TEXT NOT NULL,
    PRIMARY KEY(log_id, tree_size)
);

CREATE INDEX transparency_leaf_order
    ON transparency_leaves(log_id, leaf_index);
