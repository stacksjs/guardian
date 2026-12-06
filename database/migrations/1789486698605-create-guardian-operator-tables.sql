CREATE TABLE IF NOT EXISTS "host_commands" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "host_id" INTEGER NOT NULL REFERENCES "hosts"("id") ON DELETE CASCADE,
  "kind" TEXT CHECK ("kind" IN ('quarantine_restore', 'quarantine_delete', 'policy_sync', 'scan_now', 'feed_update')) NOT NULL,
  "payload" TEXT,
  "status" TEXT CHECK ("status" IN ('pending', 'delivered', 'completed', 'failed')) NOT NULL DEFAULT 'pending',
  "result" TEXT,
  "issued_by" TEXT,
  "reason" TEXT,
  "override_signature" INTEGER NOT NULL DEFAULT 0,
  "delivered_at" TEXT,
  "completed_at" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT,
  "uuid" TEXT
);
CREATE INDEX IF NOT EXISTS "host_commands_host_status" ON "host_commands" ("host_id", "status");
CREATE UNIQUE INDEX IF NOT EXISTS "host_commands_uuid_unique" ON "host_commands" ("uuid");

CREATE TABLE IF NOT EXISTS "audit_logs" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "actor" TEXT NOT NULL,
  "action" TEXT NOT NULL,
  "target_type" TEXT NOT NULL,
  "target_id" TEXT NOT NULL,
  "reason" TEXT,
  "metadata" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT,
  "uuid" TEXT
);
CREATE INDEX IF NOT EXISTS "audit_logs_action_created" ON "audit_logs" ("action", "created_at");
CREATE INDEX IF NOT EXISTS "audit_logs_target" ON "audit_logs" ("target_type", "target_id");
CREATE UNIQUE INDEX IF NOT EXISTS "audit_logs_uuid_unique" ON "audit_logs" ("uuid");

CREATE TABLE IF NOT EXISTS "virtual_patches" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "host_id" INTEGER NOT NULL REFERENCES "hosts"("id") ON DELETE CASCADE,
  "cve_id" TEXT NOT NULL,
  "package_name" TEXT NOT NULL,
  "site" TEXT NOT NULL,
  "policy_name" TEXT NOT NULL,
  "policy_version" TEXT,
  "rule_kind" TEXT CHECK ("rule_kind" IN ('crs_enable', 'custom_secrule')) NOT NULL DEFAULT 'custom_secrule',
  "rule_id" INTEGER NOT NULL,
  "sec_rule" TEXT NOT NULL,
  "mode" TEXT CHECK ("mode" IN ('detection', 'blocking')) NOT NULL DEFAULT 'detection',
  "status" TEXT CHECK ("status" IN ('proposed', 'approved', 'rolled_out', 'rolled_back', 'rejected')) NOT NULL DEFAULT 'proposed',
  "approved_by" TEXT,
  "approved_at" TEXT,
  "rolled_back_by" TEXT,
  "rolled_back_at" TEXT,
  "reason" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT,
  "uuid" TEXT
);
CREATE INDEX IF NOT EXISTS "virtual_patches_cve_site" ON "virtual_patches" ("cve_id", "site");
CREATE INDEX IF NOT EXISTS "virtual_patches_host_status" ON "virtual_patches" ("host_id", "status");
CREATE UNIQUE INDEX IF NOT EXISTS "virtual_patches_uuid_unique" ON "virtual_patches" ("uuid");

CREATE TABLE IF NOT EXISTS "waf_graduations" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "host_id" INTEGER REFERENCES "hosts"("id") ON DELETE SET NULL,
  "site" TEXT NOT NULL,
  "mode" TEXT CHECK ("mode" IN ('off', 'detection', 'blocking')) NOT NULL DEFAULT 'detection',
  "paranoia_level" INTEGER NOT NULL DEFAULT 1,
  "inbound_threshold" INTEGER NOT NULL DEFAULT 5,
  "outbound_threshold" INTEGER NOT NULL DEFAULT 4,
  "detection_started_at" TEXT,
  "crs_gates_passed" INTEGER NOT NULL DEFAULT 0,
  "fp_rate" REAL NOT NULL DEFAULT 0,
  "max_fp_rate" REAL NOT NULL DEFAULT 0.01,
  "min_detection_days" INTEGER NOT NULL DEFAULT 7,
  "exclusions" TEXT,
  "exclusions_reviewed" INTEGER NOT NULL DEFAULT 0,
  "graduated_by" TEXT,
  "graduated_at" TEXT,
  "rollback_reason" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT,
  "uuid" TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS "waf_graduations_site_unique" ON "waf_graduations" ("site");
CREATE UNIQUE INDEX IF NOT EXISTS "waf_graduations_uuid_unique" ON "waf_graduations" ("uuid");

CREATE TABLE IF NOT EXISTS "policy_assignments" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "policy_id" INTEGER NOT NULL REFERENCES "policies"("id") ON DELETE CASCADE,
  "target_type" TEXT CHECK ("target_type" IN ('host', 'role', 'platform', 'all')) NOT NULL,
  "target_value" TEXT NOT NULL,
  "assigned_by" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT,
  "uuid" TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS "policy_assignments_target_unique" ON "policy_assignments" ("target_type", "target_value");
CREATE UNIQUE INDEX IF NOT EXISTS "policy_assignments_uuid_unique" ON "policy_assignments" ("uuid");

CREATE TABLE IF NOT EXISTS "guardian_settings" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "key" TEXT NOT NULL,
  "value" TEXT NOT NULL,
  "updated_by" TEXT,
  "created_at" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS "guardian_settings_key_unique" ON "guardian_settings" ("key");
