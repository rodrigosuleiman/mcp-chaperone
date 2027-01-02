-- The gateway keeps its audit trail and its approvals in a database of its own, apart from
-- the data the agent works on. `chaperone db migrate` creates the tables.
CREATE DATABASE chaperone;
