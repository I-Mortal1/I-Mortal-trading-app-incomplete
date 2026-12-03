-- I_Mortal UNSELECTED local marker schema. No runtime migration/activation.
CREATE TABLE I_Mortal_account_stop_quarantine (
 account_id TEXT NOT NULL CHECK(length(account_id) BETWEEN 1 AND 160),
 agent_id TEXT NOT NULL CHECK(length(agent_id) BETWEEN 1 AND 160),
 stop_id TEXT NOT NULL UNIQUE CHECK(length(stop_id)=36),
 PRIMARY KEY(account_id,agent_id)
) WITHOUT ROWID;
