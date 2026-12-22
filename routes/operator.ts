import { route } from '@stacksjs/router'

/**
 * Operator API routes mounted under `/api/operator` (app/Routes.ts).
 * Read-only GET endpoints admit `viewer`, `auditor`, and `operator` roles (`viewer` middleware).
 * Mutations and enrolment-token inventory remain restricted to `operator`.
 */

route.get('/me', 'Actions/Operator/MeAction').middleware('auth').middleware('viewer')

// Detailed health: host counts, feed key state and the WAF controller probe.
route.get('/health', 'Actions/Operator/HealthAction').middleware('auth').middleware('viewer')

route.get('/metrics', 'Actions/Operator/MetricsAction').middleware('auth').middleware('viewer')

route.get('/overview', 'Actions/Operator/OverviewAction').middleware('auth').middleware('viewer')

route.get('/search', 'Actions/Operator/SearchAction').middleware('auth').middleware('viewer')

route.get('/detections', 'Actions/Operator/ListDetectionsAction').middleware('auth').middleware('viewer')

route.get('/detections/{id}', 'Actions/Operator/ShowDetectionAction').middleware('auth').middleware('viewer')

route.get('/quarantine', 'Actions/Operator/ListQuarantineAction').middleware('auth').middleware('viewer')

route.post('/quarantine/restore', 'Actions/Operator/RestoreQuarantineItemsAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/quarantine/delete', 'Actions/Operator/DeleteQuarantineItemsAction').parseBody(false).middleware('auth').middleware('operator')

route.get('/hosts', 'Actions/Operator/ListHostsAction').middleware('auth').middleware('viewer')

route.get('/hosts/enrolment-tokens', 'Actions/Operator/ListEnrolmentTokensAction').middleware('auth').middleware('operator')

route.delete('/hosts/enrolment-tokens/{id}', 'Actions/Operator/RevokeEnrolmentTokenAction').middleware('auth').middleware('operator')

route.get('/hosts/{id}', 'Actions/Operator/ShowHostAction').middleware('auth').middleware('viewer')

route.get('/hosts/{id}/commands', 'Actions/Operator/ListHostCommandsAction').middleware('auth').middleware('viewer')

route.post('/hosts/{id}/commands', 'Actions/Operator/QueueHostCommandAction').parseBody(false).middleware('auth').middleware('operator')

route.delete('/hosts/{id}', 'Actions/Operator/RemoveHostAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/findings/{id}/suppress', 'Actions/Operator/SuppressFindingAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/findings/{id}/unsuppress', 'Actions/Operator/UnsuppressFindingAction').middleware('auth').middleware('operator')

route.get('/cves', 'Actions/Operator/ListCvesAction').middleware('auth').middleware('viewer')

route.post('/cves/propose-patches', 'Actions/Operator/ProposeVirtualPatchesAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/virtual-patches/{id}/approve', 'Actions/Operator/ApproveVirtualPatchAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/virtual-patches/{id}/rollback', 'Actions/Operator/RollbackVirtualPatchAction').parseBody(false).middleware('auth').middleware('operator')

route.get('/waf/overview', 'Actions/Operator/WafOverviewAction').middleware('auth').middleware('viewer')

route.get('/waf/fleet', 'Actions/Operator/ListWafFleetAction').middleware('auth').middleware('viewer')

route.post('/waf/sites/{site}/exclusions', 'Actions/Operator/AddWafExclusionAction').parseBody(false).middleware('auth').middleware('operator')

route.patch('/waf/sites/{site}/checklist', 'Actions/Operator/UpdateWafChecklistAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/waf/sites/{site}/graduate', 'Actions/Operator/GraduateWafSiteAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/waf/sites/{site}/rollback', 'Actions/Operator/RollbackWafSiteAction').parseBody(false).middleware('auth').middleware('operator')

route.get('/incidents', 'Actions/Operator/ListIncidentsAction').middleware('auth').middleware('viewer')

route.get('/feeds', 'Actions/Operator/ListFeedsAction').middleware('auth').middleware('viewer')

route.post('/feeds/malwarebazaar', 'Actions/Operator/ConfigureMalwareBazaarAction').parseBody(false).middleware('auth').middleware('operator')

route.get('/policies', 'Actions/Operator/ListPoliciesAction').middleware('auth').middleware('viewer')

route.post('/policies', 'Actions/Operator/CreatePolicyAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/policies/simulate', 'Actions/Operator/SimulatePolicyAction').parseBody(false).middleware('auth').middleware('viewer')

route.post('/policies/{id}/diff', 'Actions/Operator/DiffPolicyAction').parseBody(false).middleware('auth').middleware('operator')

route.put('/policies/{id}', 'Actions/Operator/UpdatePolicyAction').parseBody(false).middleware('auth').middleware('operator')

route.delete('/policies/{id}', 'Actions/Operator/DeletePolicyAction').middleware('auth').middleware('operator')

route.post('/policies/{id}/assign', 'Actions/Operator/AssignPolicyAction').parseBody(false).middleware('auth').middleware('operator')

route.delete('/policies/{id}/assignments/{assignmentId}', 'Actions/Operator/UnassignPolicyAction').middleware('auth').middleware('operator')

route.get('/settings', 'Actions/Operator/ShowSettingsAction').middleware('auth').middleware('viewer')

route.patch('/settings', 'Actions/Operator/UpdateSettingsAction').parseBody(false).middleware('auth').middleware('operator')

route.get('/audit-logs', 'Actions/Operator/ListAuditLogsAction').middleware('auth').middleware('viewer')

route.get('/audit-logs/archive', 'Actions/Operator/AuditLogArchiveAction').middleware('auth').middleware('viewer')

route.get('/audit-logs/integrity', 'Actions/Operator/AuditLogIntegrityAction').middleware('auth').middleware('viewer')

route.get('/retention', 'Actions/Operator/RetentionPolicyAction').middleware('auth').middleware('viewer')

route.post('/retention/prune', 'Actions/Operator/PruneTelemetryAction').middleware('auth').middleware('operator')

route.get('/reports/posture', 'Actions/Operator/PostureReportAction').middleware('auth').middleware('viewer')

route.get('/alerts', 'Actions/Operator/ListAlertsAction').middleware('auth').middleware('viewer')

route.post('/alerts/channels', 'Actions/Operator/CreateAlertChannelAction').parseBody(false).middleware('auth').middleware('operator')

route.patch('/alerts/channels/{id}', 'Actions/Operator/UpdateAlertChannelAction').parseBody(false).middleware('auth').middleware('operator')

route.delete('/alerts/channels/{id}', 'Actions/Operator/DeleteAlertChannelAction').middleware('auth').middleware('operator')

route.post('/alerts/channels/{id}/test', 'Actions/Operator/TestAlertChannelAction').middleware('auth').middleware('operator')

route.post('/alerts/rules', 'Actions/Operator/UpsertAlertRuleAction').parseBody(false).middleware('auth').middleware('operator')

route.post('/alerts/sweep', 'Actions/Operator/SweepAlertsAction').middleware('auth').middleware('operator')
