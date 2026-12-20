/**
 * Process lifecycle for the desktop launcher: reading the agent's ready line within a deadline,
 * binding a remembered port that may since have been taken, and taking the agent and window down
 * with the launcher, so neither outlives it.
 */
import process from 'node:process'

/** Thrown by `readReadyLine` when no ready line arrived. */
export class StartupError extends Error {
  constructor(message: string, readonly reason: 'timeout' | 'exited') {
    super(message)
    this.name = 'StartupError'
  }
}

export interface ReadyLineOptions<T> {
  /** Returns the parsed handshake for the ready line, or null for any other line. */
  parse: (line: string) => T | null
  timeoutMs: number
  /**
   * Receives every byte after the ready line for as long as the agent runs. The stream has to be
   * read to its end: a pipe nobody reads fills, and the agent then stops at its next write.
   */
  drain?: (chunk: Uint8Array) => void
}

/**
 * Read lines from the agent's stdout until one parses as its handshake. The deadline holds even
 * while the agent writes nothing, which a loop around `read()` alone cannot promise.
 */
export async function readReadyLine<T>(stream: ReadableStream<Uint8Array>, options: ReadyLineOptions<T>): Promise<T> {
  const reader = stream.getReader()
  const decoder = new TextDecoder()
  let timer: ReturnType<typeof setTimeout> | undefined
  const expired = new Promise<'expired'>((resolve) => {
    timer = setTimeout(() => resolve('expired'), options.timeoutMs)
  })
  let buffered = ''
  try {
    for (;;) {
      const next = await Promise.race([reader.read(), expired])
      if (next === 'expired') {
        await reader.cancel().catch(() => {})
        throw new StartupError(`The agent did not report ready within ${options.timeoutMs}ms.`, 'timeout')
      }
      if (next.done)
        throw new StartupError('The agent exited before it reported ready.', 'exited')
      buffered += decoder.decode(next.value, { stream: true })
      let newline = buffered.indexOf('\n')
      while (newline >= 0) {
        const parsed = options.parse(buffered.slice(0, newline).trim())
        buffered = buffered.slice(newline + 1)
        if (parsed !== null) {
          void drainRest(reader, buffered, options.drain)
          return parsed
        }
        newline = buffered.indexOf('\n')
      }
    }
  }
  finally {
    clearTimeout(timer)
  }
}

async function drainRest(reader: ReadableStreamDefaultReader<Uint8Array>, leftover: string, sink?: (chunk: Uint8Array) => void): Promise<void> {
  if (leftover && sink)
    sink(new TextEncoder().encode(leftover))
  try {
    for (;;) {
      const next = await reader.read()
      if (next.done)
        return
      sink?.(next.value)
    }
  }
  catch {
    // The agent went away; there is nothing left to read.
  }
}

/**
 * Serve on the remembered port, or on any free port when another process has taken it since.
 * Any other failure to listen is not a reason to move, so it is thrown.
 */
export function serveOnRememberedPort<S>(serve: (port: number) => S, rememberedPort: number): S {
  if (!Number.isInteger(rememberedPort) || rememberedPort <= 0 || rememberedPort > 65535)
    return serve(0)
  try {
    return serve(rememberedPort)
  }
  catch (err) {
    if ((err as { code?: string }).code !== 'EADDRINUSE')
      throw err
    return serve(0)
  }
}

export interface Child {
  kill: (signal?: NodeJS.Signals | number) => void
  readonly exited: Promise<number>
}

export const FORWARDED_SIGNALS = ['SIGTERM', 'SIGINT', 'SIGHUP'] as const

/**
 * Stop every child: SIGTERM first, then SIGKILL for any still running after `graceMs`.
 * Resolves once all of them have exited.
 */
export async function stopChildren(children: readonly Child[], graceMs = 5_000): Promise<void> {
  for (const child of children)
    child.kill('SIGTERM')
  const timer = setTimeout(() => {
    for (const child of children)
      child.kill('SIGKILL')
  }, graceMs)
  try {
    await Promise.all(children.map(child => child.exited))
  }
  finally {
    clearTimeout(timer)
  }
}

/**
 * When the launcher is told to stop, stop its children before it exits, so the agent and the
 * window never keep running without it. Returns a function that removes the handlers.
 */
export function stopChildrenOnSignal(children: () => readonly Child[], exit: (code: number) => void = code => process.exit(code), graceMs?: number): () => void {
  let stopping = false
  const handlers = FORWARDED_SIGNALS.map((signal) => {
    const handler = () => {
      if (stopping)
        return
      stopping = true
      // 128 + signal number, as a shell reports a process a signal ended.
      const code = 128 + ({ SIGHUP: 1, SIGINT: 2, SIGTERM: 15 } as const)[signal]
      void stopChildren(children(), graceMs).finally(() => exit(code))
    }
    process.on(signal, handler)
    return [signal, handler] as const
  })
  return () => {
    for (const [signal, handler] of handlers)
      process.off(signal, handler)
  }
}

/**
 * Call `onOrphaned` once this process's parent is no longer `parentPid`. A launcher killed
 * outright gets no chance to stop its children, so the agent watches for that itself.
 */
export function whenOrphaned(parentPid: number, onOrphaned: () => void, intervalMs = 2_000, currentParent: () => number = () => process.ppid): () => void {
  const timer = setInterval(() => {
    if (currentParent() !== parentPid) {
      clearInterval(timer)
      onOrphaned()
    }
  }, intervalMs)
  timer.unref?.()
  return () => clearInterval(timer)
}
