/** Asking the engine how it is, for the commands that report on it. */
import { EngineClient, type EngineClientOptions, type EngineCoverage, EngineUnavailableError } from '@guardian/core'

export interface EngineHealth {
  transport: EngineClient['transport']
  /** It opened, and answers. A healthy engine may still be the EICAR-only baseline: see `coverage`. */
  healthy: boolean
  /** Null when it cannot say: a socket engine that is down answers no VERSION. */
  version: string | null
  coverage: EngineCoverage
  degradedReason: string | null
  /** Why a fail-closed engine refused to open, or null. */
  unavailable: string | null
  /** The engine in a few words, for a line of text. */
  summary: string
}

/** Open the engine `options` describe, ask it, and close it again. */
export async function probeEngine(options: EngineClientOptions): Promise<EngineHealth> {
  const engine = new EngineClient(options)
  try {
    let unavailable: string | null = null
    try {
      await engine.open()
    }
    catch (err) {
      if (!(err instanceof EngineUnavailableError))
        throw err
      unavailable = err.message
    }
    const healthy = unavailable === null && await engine.ping()
    // It may answer PING and then stop answering: as unknown as if it had never answered.
    const version = healthy ? await engine.version().catch(() => null) : null
    const { mode, degradedReason } = engine.coverage()
    return {
      transport: engine.transport,
      healthy,
      version,
      coverage: mode,
      degradedReason,
      unavailable,
      summary: !healthy ? (engine.transport === 'socket' ? 'offline' : 'unavailable') : mode === 'baseline' ? 'EICAR test signature only' : 'healthy',
    }
  }
  finally {
    await engine.close()
  }
}
