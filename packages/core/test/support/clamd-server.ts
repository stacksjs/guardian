import { Buffer } from 'node:buffer'
import * as fs from 'node:fs'
import * as net from 'node:net'
import { scanBufferBaseline } from '../../src/engine'

/**
 * Start a lightweight local clamd-compatible Unix or TCP server backed by `scanBufferBaseline`.
 * Useful for integration testing both socket and in-process engine paths against the same payloads.
 */
export function startClamdMockServer(
  listen: { socketPath: string } | { port: number, host?: string },
): Promise<{ address: string, close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      let buffer = Buffer.alloc(0)
      let inStream = false
      const payloadChunks: Buffer[] = []

      const processBuffer = () => {
        if (!inStream) {
          const nul = buffer.indexOf(0)
          const nl = buffer.indexOf(0x0A)
          const end = nul !== -1 ? nul : nl
          if (end === -1)
            return
          let cmd = buffer.subarray(0, end).toString('utf8').trim()
          buffer = buffer.subarray(end + 1)
          if (cmd.startsWith('z') || cmd.startsWith('n'))
            cmd = cmd.slice(1)

          if (cmd === 'PING') {
            socket.end('PONG\0')
            return
          }
          if (cmd === 'VERSION') {
            socket.end('zavd 0.1.0/mock\0')
            return
          }
          if (cmd === 'RELOAD') {
            socket.end('RELOADING\0')
            return
          }
          if (cmd === 'STATS') {
            socket.end('POOLS: 1\nSTATE: VALID PRIMARY\nEND\0')
            return
          }
          if (cmd === 'INSTREAM') {
            inStream = true
          }
          else {
            socket.end(`UNKNOWN COMMAND: ${cmd}\0`)
            return
          }
        }

        while (inStream) {
          if (buffer.length < 4)
            return
          const chunkLen = buffer.readUInt32BE(0)
          if (chunkLen === 0) {
            const full = Buffer.concat(payloadChunks)
            const verdict = scanBufferBaseline(new Uint8Array(full.buffer, full.byteOffset, full.byteLength))
            socket.end(verdict.clean ? 'stream: OK\0' : `stream: ${verdict.signature} FOUND\0`)
            return
          }
          if (buffer.length < 4 + chunkLen)
            return
          payloadChunks.push(Buffer.from(buffer.subarray(4, 4 + chunkLen)))
          buffer = buffer.subarray(4 + chunkLen)
        }
      }

      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, Buffer.from(chunk)])
        processBuffer()
      })
    })

    server.on('error', reject)
    if ('socketPath' in listen) {
      if (fs.existsSync(listen.socketPath))
        fs.unlinkSync(listen.socketPath)
      server.listen(listen.socketPath, () => {
        resolve({
          address: listen.socketPath,
          close: () => new Promise<void>(res => server.close(() => {
            try {
              if (fs.existsSync(listen.socketPath))
                fs.unlinkSync(listen.socketPath)
            }
            catch {
              // ignore cleanup errors
            }
            res()
          })),
        })
      })
    }
    else {
      server.listen(listen.port, listen.host ?? '127.0.0.1', () => {
        const addr = server.address() as net.AddressInfo
        resolve({
          address: `${addr.address}:${addr.port}`,
          close: () => new Promise<void>(res => server.close(() => res())),
        })
      })
    }
  })
}
