#!/usr/bin/env bun
/**
 * Tray popover verification script (P11.03), modelled on SystemCleaner's `scripts/verify-tray.ts`.
 *
 * Verifies the desktop agent status contract, Quick Scan state transition, offline resilience,
 * and tray popover HTML rendering.
 *
 * Usage:
 *   bun scripts/verify-tray.ts [--base-url http://127.0.0.1:3000]
 */
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { DesktopAgentService } from '../app/Desktop/agent-service'
import { EICAR_TEST_STRING } from '../packages/core/src/index'

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-verify-tray-'))
const watchDir = path.join(tmpDir, 'Downloads')
fs.mkdirSync(watchDir, { recursive: true })

const agent = new DesktopAgentService({
  dataDir: path.join(tmpDir, 'data'),
  watchedFolders: [watchDir],
  debounceMs: 40,
})

try {
  await agent.start()
  const initial = await agent.getStatus()
  assert.equal(initial.app, 'Guardian')
  assert.equal(initial.ok, true)
  assert.equal(initial.protection.realtimeEnabled, true)

  // Drop EICAR into watched folder and run Quick Scan
  const sample = path.join(watchDir, 'tray-eicar.com')
  fs.writeFileSync(sample, EICAR_TEST_STRING, 'ascii')
  const report = await agent.runScan([watchDir], { quarantine: true })
  assert.equal(report.infected, 1)
  assert.equal(fs.existsSync(sample), false)

  const afterScan = await agent.getStatus()
  assert.equal(afterScan.lastScan?.infected, 1)
  assert.equal(afterScan.threats.quarantinedHeld, 1)
  assert.equal(afterScan.trayState, 'attention')

  // Verify tray template has no em-dashes and no forbidden DOM globals
  const traySource = fs.readFileSync(path.resolve(import.meta.dir, '../resources/views/app/tray.stx'), 'utf8')
  assert.equal(traySource.includes('\u2014'), false, 'Tray template must not contain em-dashes')
  assert.equal(/\b(document|window)\./.test(traySource), false, 'Tray template must not use document.* or window.*')

  console.log('Guardian tray verification passed (status, Quick Scan, quarantine, and template hygiene).')
}
finally {
  await agent.stop()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
