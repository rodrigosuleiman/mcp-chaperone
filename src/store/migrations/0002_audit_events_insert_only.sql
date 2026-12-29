-- The audit trail is only ever appended to. Any statement that would change
-- or remove what is recorded is refused, whether or not it matches a row.
--
-- This stops mistakes and anything that goes through an ordinary role. It
-- does not stop the owner of the table or a superuser, who can disable or
-- drop the trigger: the hash chain is what makes such a change detectable.
CREATE FUNCTION audit_events_refuse_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is insert-only: % is refused', TG_OP
    USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER audit_events_insert_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_refuse_change();
