/**
 * Loading a dashboard page's data. A failure (the database locked, unreachable or mid-migration)
 * renders the page with an alert in place of its content instead of a 500 that loses the
 * navigation too, and the cause goes to the log, not into the page, where it could name tables,
 * columns or file paths.
 */
import { log } from '@stacksjs/logging'

export interface PageLoad<T> {
  /** The data, or null when it could not be loaded. */
  data: T | null
  /** What to tell the operator when it could not be, or ''. */
  loadError: string
}

function failed<T>(what: string, err: unknown): PageLoad<T> {
  log.error(`[dashboard] could not load the ${what}`, err)
  return { data: null, loadError: `The ${what} could not be loaded, so none are shown. Reload the page to try again; the server log says what went wrong.` }
}

export function loadPageData<T>(what: string, load: () => T): PageLoad<T> {
  try {
    return { data: load(), loadError: '' }
  }
  catch (err) {
    return failed(what, err)
  }
}

export async function loadPageDataAsync<T>(what: string, load: () => Promise<T>): Promise<PageLoad<T>> {
  try {
    return { data: await load(), loadError: '' }
  }
  catch (err) {
    return failed(what, err)
  }
}
