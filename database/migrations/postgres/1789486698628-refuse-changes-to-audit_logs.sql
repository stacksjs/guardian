-- The audit log only grows. Once an entry is in the hash chain (app/Guardian/audit.ts) the
-- database refuses to change it, and it refuses to delete any entry. An entry written before the
-- chain started may still be given its place in it. Written by hand: a model cannot describe a
-- trigger.
CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only';
END;
$$;
DROP TRIGGER IF EXISTS "audit_logs_refuse_update" ON "audit_logs";
CREATE TRIGGER "audit_logs_refuse_update" BEFORE UPDATE ON "audit_logs"
FOR EACH ROW WHEN (OLD."chain_seq" IS NOT NULL) EXECUTE FUNCTION audit_logs_append_only();
DROP TRIGGER IF EXISTS "audit_logs_refuse_delete" ON "audit_logs";
CREATE TRIGGER "audit_logs_refuse_delete" BEFORE DELETE ON "audit_logs"
FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
