import { describe, expect, it } from 'bun:test'
import { StartupError, readReadyLine, serveOnRememberedPort, stopChildren, whenOrphaned } from '../../app/Desktop/supervisor'

const parse = (line: string) => (line.startsWith('READY ') ? line.slice(6) : null)

/** A stdout stream the test writes to by hand, and can leave silent. */
function pipe() {
  let controller!: ReadableStreamDefaultController<Uint8Array>
  const stream = new ReadableStream<Uint8Array>({ start(c) { controller = c } })
  const encoder = new TextEncoder()
  return {
    stream,
    write: (text: string) => controller.enqueue(encoder.encode(text)),
    end: () => controller.close(),
  }
}

describe('reading the agent ready line', () => {
  it('times out while the agent writes nothing at all', async () => {
    const { stream } = pipe()
    const started = Date.now()
    const error = await readReadyLine(stream, { parse, timeoutMs: 150 }).catch(e => e)
    expect(error).toBeInstanceOf(StartupError)
    expect(error.reason).toBe('timeout')
    expect(Date.now() - started).toBeLessThan(1_000)
  })

  it('fails at once when the agent exits first', async () => {
    const out = pipe()
    out.write('starting\n')
    out.end()
    const error = await readReadyLine(out.stream, { parse, timeoutMs: 5_000 }).catch(e => e)
    expect(error.reason).toBe('exited')
  })

  it('finds the line among others and split across chunks, then keeps the pipe drained', async () => {
    const out = pipe()
    const drained: string[] = []
    const decoder = new TextDecoder()
    out.write('log one\nREA')
    out.write('DY port-1\nafter')
    const ready = await readReadyLine(out.stream, { parse, timeoutMs: 1_000, drain: c => drained.push(decoder.decode(c)) })
    expect(ready).toBe('port-1')

    // Far more than a pipe holds: without a reader the agent would stop at its next write.
    const big = 'x'.repeat(256 * 1024)
    out.write(big)
    out.end()
    await Bun.sleep(20)
    expect(drained.join('')).toBe(`after${big}`)
  })
})

describe('binding the remembered port', () => {
  it('moves to a free port when another program holds the remembered one', () => {
    const holder = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('other') })
    const serve = (port: number) => Bun.serve({ hostname: '127.0.0.1', port, fetch: () => new Response('agent') })
    const server = serveOnRememberedPort(serve, holder.port!)
    try {
      expect(server.port).not.toBe(holder.port)
      expect(server.port).toBeGreaterThan(0)
    }
    finally {
      server.stop(true)
      holder.stop(true)
    }
  })

  it('keeps the remembered port when it is free, and rethrows any other failure', () => {
    const probe = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('') })
    const free = probe.port!
    probe.stop(true)
    const server = serveOnRememberedPort(port => Bun.serve({ hostname: '127.0.0.1', port, fetch: () => new Response('') }), free)
    expect(server.port).toBe(free)
    server.stop(true)

    expect(() => serveOnRememberedPort(() => { throw Object.assign(new Error('denied'), { code: 'EACCES' }) }, 80)).toThrow('denied')
  })
})

describe('stopping children', () => {
  it('stops a child that ignores SIGTERM with SIGKILL after the grace period', async () => {
    const child = Bun.spawn([process.execPath, '-e', 'process.on("SIGTERM", () => {}); setInterval(() => {}, 1000); console.log("ready")'], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 30_000, killSignal: 'SIGKILL' })
    // Signalled before its handler is installed, the child would simply end on the SIGTERM.
    await child.stdout.getReader().read()
    const started = Date.now()
    await stopChildren([child], 200)
    expect(child.signalCode).toBe('SIGKILL')
    expect(Date.now() - started).toBeLessThan(2_000)
  })

  it('notices when the parent process is gone', async () => {
    let parent = 4242
    let orphaned = 0
    const stop = whenOrphaned(4242, () => orphaned++, 10, () => parent)
    await Bun.sleep(40)
    expect(orphaned).toBe(0)
    parent = 1
    await Bun.sleep(40)
    expect(orphaned).toBe(1)
    stop()
  })
})

describe('the bundled agent process', () => {
  const launcher = new URL('../../app/Desktop/launcher.ts', import.meta.url).pathname

  async function startAgent(env: Record<string, string>) {
    const fs = await import('node:fs')
    const os = await import('node:os')
    const path = await import('node:path')
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-agent-proc-'))
    const proc = Bun.spawn([process.execPath, launcher, 'agent'], {
      env: { PATH: process.env.PATH ?? '', HOME: home, GUARDIAN_DATA_DIR: path.join(home, 'data'), ...env },
      stdout: 'pipe',
      stderr: 'ignore',
      // A backstop past the tests' own limits: an agent that never stops is killed, not orphaned.
      timeout: 60_000,
      killSignal: 'SIGKILL',
    })
    const cleanup = () => {
      proc.kill('SIGKILL')
      fs.rmSync(home, { recursive: true, force: true })
    }
    return { proc, cleanup }
  }

  it('moves off a taken port, and stops on SIGHUP', async () => {
    const holder = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('other') })
    const { proc, cleanup } = await startAgent({ GUARDIAN_AGENT_PORT: String(holder.port) })
    try {
      const { parseAgentHandshake } = await import('../../app/Desktop/launcher')
      const ready = await readReadyLine(proc.stdout, { parse: parseAgentHandshake, timeoutMs: 15_000 })
      expect(ready.port).not.toBe(holder.port)
      proc.kill('SIGHUP')
      expect(await proc.exited).toBe(0)
    }
    finally {
      cleanup()
      holder.stop(true)
    }
  }, 30_000)

  it('stops by itself once its launcher is gone', async () => {
    // A launcher pid that is not the agent's parent looks to the agent like one that has died.
    const { proc, cleanup } = await startAgent({ GUARDIAN_LAUNCHER_PID: '999999' })
    try {
      const exited = await Promise.race([proc.exited, Bun.sleep(15_000).then(() => 'still running')])
      expect(exited).toBe(0)
    }
    finally {
      cleanup()
    }
  }, 30_000)
})
