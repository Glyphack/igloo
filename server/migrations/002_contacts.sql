CREATE TABLE IF NOT EXISTS contacts (
    user_a_id INTEGER NOT NULL,
    user_b_id INTEGER NOT NULL,
    PRIMARY KEY (user_a_id, user_b_id),
    CHECK (user_a_id < user_b_id),
    FOREIGN KEY (user_a_id) REFERENCES users(id),
    FOREIGN KEY (user_b_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_contacts_user_b ON contacts(user_b_id);
