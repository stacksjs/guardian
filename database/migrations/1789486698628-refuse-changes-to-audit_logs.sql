-- The audit log only grows. Once an entry is in the hash chain (app/Guardian/audit.ts) the
-- database refuses to change it, and it refuses to delete any entry. An entry written before the
-- chain started may still be given its place in it. Written by hand: a model cannot describe a
-- trigger.
--
-- SQLite deletes the row an `OR REPLACE` conflicts with without running its delete trigger, so
-- the first two also refuse a write that would take the place of another entry.
CREATE TRIGGER IF NOT EXISTS "audit_logs_refuse_replace" BEFORE INSERT ON "audit_logs"
WHEN EXISTS (SELECT 1 FROM "audit_logs" WHERE "id" = NEW."id")
  OR EXISTS (SELECT 1 FROM "audit_logs" WHERE "uuid" = NEW."uuid")
  OR EXISTS (SELECT 1 FROM "audit_logs" WHERE "chain_seq" = NEW."chain_seq")
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
CREATE TRIGGER IF NOT EXISTS "audit_logs_refuse_update" BEFORE UPDATE ON "audit_logs"
WHEN OLD."chain_seq" IS NOT NULL
  OR EXISTS (SELECT 1 FROM "audit_logs" WHERE "id" = NEW."id" AND "id" <> OLD."id")
  OR EXISTS (SELECT 1 FROM "audit_logs" WHERE "uuid" = NEW."uuid" AND "id" <> OLD."id")
  OR EXISTS (SELECT 1 FROM "audit_logs" WHERE "chain_seq" = NEW."chain_seq" AND "id" <> OLD."id")
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
CREATE TRIGGER IF NOT EXISTS "audit_logs_refuse_delete" BEFORE DELETE ON "audit_logs"
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
