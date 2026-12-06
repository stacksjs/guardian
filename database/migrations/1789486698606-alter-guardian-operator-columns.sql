ALTER TABLE "findings" ADD COLUMN "suppression_reason" TEXT;
ALTER TABLE "findings" ADD COLUMN "suppression_expires_at" TEXT;
ALTER TABLE "findings" ADD COLUMN "suppressed_by" TEXT;

ALTER TABLE "policies" ADD COLUMN "description" TEXT;
ALTER TABLE "policies" ADD COLUMN "exclusions" TEXT;

ALTER TABLE "quarantine_items" ADD COLUMN "host_id" INTEGER REFERENCES "hosts"("id");
ALTER TABLE "quarantine_items" ADD COLUMN "sha256" TEXT;
ALTER TABLE "quarantine_items" ADD COLUMN "signature" TEXT;
ALTER TABLE "quarantine_items" ADD COLUMN "restored_by" TEXT;
ALTER TABLE "quarantine_items" ADD COLUMN "restore_override" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "quarantine_items" ADD COLUMN "restore_reason" TEXT;
ALTER TABLE "quarantine_items" ADD COLUMN "deleted_by" TEXT;
ALTER TABLE "quarantine_items" ADD COLUMN "delete_reason" TEXT;
