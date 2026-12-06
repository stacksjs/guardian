CREATE TABLE IF NOT EXISTS "host_commands" (
  "id" BIGSERIAL PRIMARY KEY,
  "host_id" bigint NOT NULL REFERENCES "hosts"("id") ON DELETE CASCADE,
  "kind" text NOT NULL CHECK ("kind" IN ('quarantine_restore', 'quarantine_delete', 'policy_sync', 'scan_now', 'feed_update')),
  "payload" text,
  "status" text NOT NULL DEFAULT 'pending' CHECK ("status" IN ('pending', 'delivered', 'completed', 'failed')),
  "result" text,
  "issued_by" text,
  "reason" text,
  "override_signature" boolean NOT NULL DEFAULT false,
  "delivered_at" timestamp,
  "completed_at" timestamp,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp,
  "uuid" text
);
CREATE INDEX IF NOT EXISTS "host_commands_host_status" ON "host_commands" ("host_id", "status");
CREATE UNIQUE INDEX IF NOT EXISTS "host_commands_uuid_unique" ON "host_commands" ("uuid");

CREATE TABLE IF NOT EXISTS "audit_logs" (
  "id" BIGSERIAL PRIMARY KEY,
  "actor" text NOT NULL,
  "action" text NOT NULL,
  "target_type" text NOT NULL,
  "target_id" text NOT NULL,
  "reason" text,
  "metadata" text,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp,
  "uuid" text
);
CREATE INDEX IF NOT EXISTS "audit_logs_action_created" ON "audit_logs" ("action", "created_at");
CREATE INDEX IF NOT EXISTS "audit_logs_target" ON "audit_logs" ("target_type", "target_id");
CREATE UNIQUE INDEX IF NOT EXISTS "audit_logs_uuid_unique" ON "audit_logs" ("uuid");

CREATE TABLE IF NOT EXISTS "virtual_patches" (
  "id" BIGSERIAL PRIMARY KEY,
  "host_id" bigint NOT NULL REFERENCES "hosts"("id") ON DELETE CASCADE,
  "cve_id" text NOT NULL,
  "package_name" text NOT NULL,
  "site" text NOT NULL,
  "policy_name" text NOT NULL,
  "policy_version" text,
  "rule_kind" text NOT NULL DEFAULT 'custom_secrule' CHECK ("rule_kind" IN ('crs_enable', 'custom_secrule')),
  "rule_id" integer NOT NULL,
  "sec_rule" text NOT NULL,
  "mode" text NOT NULL DEFAULT 'detection' CHECK ("mode" IN ('detection', 'blocking')),
  "status" text NOT NULL DEFAULT 'proposed' CHECK ("status" IN ('proposed', 'approved', 'rolled_out', 'rolled_back', 'rejected')),
  "approved_by" text,
  "approved_at" timestamp,
  "rolled_back_by" text,
  "rolled_back_at" timestamp,
  "reason" text,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp,
  "uuid" text
);
CREATE INDEX IF NOT EXISTS "virtual_patches_cve_site" ON "virtual_patches" ("cve_id", "site");
CREATE INDEX IF NOT EXISTS "virtual_patches_host_status" ON "virtual_patches" ("host_id", "status");
CREATE UNIQUE INDEX IF NOT EXISTS "virtual_patches_uuid_unique" ON "virtual_patches" ("uuid");

CREATE TABLE IF NOT EXISTS "waf_graduations" (
  "id" BIGSERIAL PRIMARY KEY,
  "host_id" bigint REFERENCES "hosts"("id") ON DELETE SET NULL,
  "site" text NOT NULL,
  "mode" text NOT NULL DEFAULT 'detection' CHECK ("mode" IN ('off', 'detection', 'blocking')),
  "paranoia_level" integer NOT NULL DEFAULT 1,
  "inbound_threshold" integer NOT NULL DEFAULT 5,
  "outbound_threshold" integer NOT NULL DEFAULT 4,
  "detection_started_at" timestamp,
  "crs_gates_passed" boolean NOT NULL DEFAULT false,
  "fp_rate" double precision NOT NULL DEFAULT 0,
  "max_fp_rate" double precision NOT NULL DEFAULT 0.01,
  "min_detection_days" integer NOT NULL DEFAULT 7,
  "exclusions" text,
  "exclusions_reviewed" boolean NOT NULL DEFAULT false,
  "graduated_by" text,
  "graduated_at" timestamp,
  "rollback_reason" text,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp,
  "uuid" text
);
CREATE UNIQUE INDEX IF NOT EXISTS "waf_graduations_site_unique" ON "waf_graduations" ("site");
CREATE UNIQUE INDEX IF NOT EXISTS "waf_graduations_uuid_unique" ON "waf_graduations" ("uuid");

CREATE TABLE IF NOT EXISTS "policy_assignments" (
  "id" BIGSERIAL PRIMARY KEY,
  "policy_id" bigint NOT NULL REFERENCES "policies"("id") ON DELETE CASCADE,
  "target_type" text NOT NULL CHECK ("target_type" IN ('host', 'role', 'platform', 'all')),
  "target_value" text NOT NULL,
  "assigned_by" text,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp,
  "uuid" text
);
CREATE UNIQUE INDEX IF NOT EXISTS "policy_assignments_target_unique" ON "policy_assignments" ("target_type", "target_value");
CREATE UNIQUE INDEX IF NOT EXISTS "policy_assignments_uuid_unique" ON "policy_assignments" ("uuid");

CREATE TABLE IF NOT EXISTS "guardian_settings" (
  "id" BIGSERIAL PRIMARY KEY,
  "key" text NOT NULL,
  "value" text NOT NULL,
  "updated_by" text,
  "created_at" timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
  "updated_at" timestamp
);
CREATE UNIQUE INDEX IF NOT EXISTS "guardian_settings_key_unique" ON "guardian_settings" ("key");

ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "suppression_reason" text;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "suppression_expires_at" timestamp;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "suppressed_by" text;

ALTER TABLE "policies" ADD COLUMN IF NOT EXISTS "description" text;
ALTER TABLE "policies" ADD COLUMN IF NOT EXISTS "exclusions" text;

ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "host_id" bigint REFERENCES "hosts"("id");
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "sha256" text;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "signature" text;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "restored_by" text;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "restore_override" boolean NOT NULL DEFAULT false;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "restore_reason" text;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "deleted_by" text;
ALTER TABLE "quarantine_items" ADD COLUMN IF NOT EXISTS "delete_reason" text;
