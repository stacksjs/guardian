/**
 * What the window (`Main.stx`) and the menu bar popover (`Tray.stx`) both need to talk to the
 * agent and to say how protected this Mac is, so the two can never disagree.
 *
 * `fetch` with a relative URL goes to the app's own agent (`app/Desktop/Agent.ts`).
 */
import { isNativeScreen, nativeCraft } from '@stacksjs/stx/native/session'

export type AgentBody = Record<string, any>

const craft = isNativeScreen() ? nativeCraft('Guardian') : null

/** The app's window and menu bar, or null outside the app (a test without them). */
export const desktop = craft?.desktop ?? null

/** Tells a screen when its window gets the focus and loses it. */
export const navigation = craft?.navigation ?? null

/** How often a screen reads the agent's status while it is looked at. */
export const POLL_MS = 5000

/** The agent's JSON body, or what it says went wrong as a thrown Error (`message`; `error` is only the kind). */
export async function agentJson(res: Response): Promise<AgentBody> {
  const body = await res.json().catch(() => ({})) as AgentBody
  if (!res.ok)
    throw new Error(typeof body.message === 'string' ? body.message : `The agent answered ${res.status}.`)
  return body
}

export async function agentGet(url: string): Promise<AgentBody> {
  return agentJson(await fetch(url))
}

export async function agentSend(url: string, body?: AgentBody, method: 'POST' | 'PATCH' = 'POST'): Promise<AgentBody> {
  return agentJson(await fetch(url, body
    ? { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { method }))
}

export function errorText(err: unknown, fallback: string): string {
  // A failed fetch says only "Load failed" or similar: name what did not answer instead.
  return err instanceof TypeError ? 'Could not reach the Guardian agent.' : err instanceof Error ? err.message : fallback
}

/** What keeps protection from being what the user set up, or an empty string. */
export function degradedText(status: AgentBody | null): string {
  const p = status?.protection
  if (!p)
    return ''
  if (p.coverage === 'baseline')
    return `Malware detection is off: ${p.degradedReason || 'no signature database'}`
  return p.degradedReason ? `Protection is degraded: ${p.degradedReason}` : (p.policyError || '')
}

/**
 * The latest scan, whichever screen or schedule ran it. `report` is the one this screen ran: it says
 * more than the status does, until a later scan has finished.
 */
export function lastScanText(status: AgentBody | null, report: AgentBody | null): string {
  const last = status?.lastScan
  if (report && !(last?.finishedAt > report.finishedAt))
    return scanText(report)
  return last ? `${last.files} file(s) scanned, ${last.infected} threat(s).` : 'No scan since Guardian started.'
}

/** The outcome of a scan in a sentence or two. */
export function scanText(report: AgentBody): string {
  const detections = (report.detections || []) as AgentBody[]
  const held = detections.filter(d => d.action === 'quarantined').length
  const failed = (report.notQuarantined || []).length
  const unscanned = (report.limited || 0) + (report.errors || 0)
  return [
    `Scanned ${report.files} file(s), found ${report.infected} threat(s).`,
    held > 0 ? `${held} moved to quarantine.` : '',
    failed > 0 ? `${failed} could not be moved to quarantine: ${report.notQuarantined[0].error}.` : '',
    unscanned > 0 ? `${unscanned} file(s) could not be fully scanned.` : '',
  ].filter(Boolean).join(' ')
}
