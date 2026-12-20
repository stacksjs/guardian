import { useRequestEvent } from '@stacksjs/config'

/**
 * What a dashboard page's own URL asks it to show: `?host=` on Hosts, `?cve=` and `?kev=true` on
 * Vulnerabilities, `?id=` on Detections and `?site=` on Web firewall. Links across the dashboard
 * (risk deductions, correlated incidents, search results) point there.
 *
 * Read from the request the page is rendering; outside one (a test or a static render) the
 * query is empty and every page shows its default view.
 */
export function pageQuery(): Record<string, string> {
  return useRequestEvent().query
}

/** A positive whole-number id from the query, or null when there is none or it is not one. */
export function queryId(value: string | undefined): number | null {
  if (!value || !/^\d{1,15}$/.test(value))
    return null
  const id = Number(value)
  return id > 0 ? id : null
}

/** A short text filter from the query, trimmed, or undefined when it is empty or too long. */
export function queryText(value: string | undefined, max = 200): string | undefined {
  const text = value?.trim()
  return text && text.length <= max ? text : undefined
}

/** Whether a flag such as `?kev=true` is set. */
export function queryFlag(value: string | undefined): boolean {
  return value === 'true' || value === '1'
}
