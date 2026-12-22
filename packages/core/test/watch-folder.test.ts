import { afterEach, describe, expect, it, spyOn } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { type FolderWatcher, watchFolder } from '../src/index'

const dirs: string[] = []
const open: FolderWatcher[] = []

function folder(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-watch-folder-'))
  dirs.push(dir)
  return dir
}

async function until(check: () => boolean): Promise<boolean> {
  const deadline = Date.now() + 4_000
  while (!check() && Date.now() < deadline)
    await Bun.sleep(10)
  return check()
}

afterEach(() => {
  for (const watcher of open.splice(0))
    watcher.close()
  for (const dir of dirs.splice(0))
    fs.rmSync(dir, { recursive: true, force: true })
})

describe('watching a folder', () => {
  it('finds what landed before the system attached the watcher, and nothing older or skipped', async () => {
    const dir = folder()
    fs.mkdirSync(path.join(dir, 'skipped'))
    fs.writeFileSync(path.join(dir, 'old.txt'), 'here before')
    await Bun.sleep(20)
    // A watcher that never reports anything is one that was attached too late for every change.
    const silent = spyOn(fs, 'watch').mockImplementation((() => ({ close: () => {} })) as unknown as typeof fs.watch)
    const changed: string[] = []
    try {
      open.push(watchFolder(dir, { debounceMs: 5, settleMs: 100, skip: file => path.basename(file) === 'skipped', onChange: file => changed.push(path.relative(dir, file)) }))
    }
    finally {
      silent.mockRestore()
    }
    fs.writeFileSync(path.join(dir, 'new.txt'), 'x')
    fs.writeFileSync(path.join(dir, 'skipped', 'new.txt'), 'x')
    // A file moved in keeps the times of its contents, so only its change time gives it away.
    const elsewhere = path.join(folder(), 'moved.txt')
    fs.writeFileSync(elsewhere, 'x')
    fs.utimesSync(elsewhere, new Date('2020-01-01'), new Date('2020-01-01'))
    fs.renameSync(elsewhere, path.join(dir, 'moved.txt'))

    await until(() => changed.length >= 2)
    await Bun.sleep(100)
    expect(changed.sort()).toEqual(['moved.txt', 'new.txt'])
  })

  it.each([['the last kernel tick', 10], ['every second one', 2_000]])('finds a file whose time is cut to %s', async (_name, unit) => {
    const dir = folder()
    const silent = spyOn(fs, 'watch').mockImplementation((() => ({ close: () => {} })) as unknown as typeof fs.watch)
    const coarse = spyOn(fs.promises, 'lstat').mockImplementation((async (file: string) =>
      ({ ctimeMs: Math.floor(fs.lstatSync(file).ctimeMs / unit) * unit })) as unknown as typeof fs.promises.lstat)
    const changed: string[] = []
    try {
      open.push(watchFolder(dir, { debounceMs: 5, settleMs: 20, onChange: file => changed.push(path.basename(file)) }))
      fs.writeFileSync(path.join(dir, 'new.txt'), 'x')
      await until(() => changed.length > 0)
    }
    finally {
      silent.mockRestore()
      coarse.mockRestore()
    }
    expect(changed).toEqual(['new.txt'])
  })

  it('passes a file on again only if it changed since its event', async () => {
    const dir = folder()
    let report: (event: string, name: string) => void = () => {}
    const manual = spyOn(fs, 'watch').mockImplementation(((_dir: string, _options: object, listener: typeof report) => {
      report = listener
      return { close: () => {} }
    }) as unknown as typeof fs.watch)
    const changed: string[] = []
    try {
      open.push(watchFolder(dir, { debounceMs: 5, settleMs: 300, onChange: file => changed.push(path.basename(file)) }))
    }
    finally {
      manual.mockRestore()
    }
    for (const name of ['same.txt', 'rewritten.txt']) {
      fs.writeFileSync(path.join(dir, name), 'x')
      report('change', name)
    }
    await until(() => changed.length === 2)
    await Bun.sleep(30)
    fs.writeFileSync(path.join(dir, 'rewritten.txt'), 'y')
    await until(() => changed.length === 3)
    await Bun.sleep(100)
    expect(changed.sort()).toEqual(['rewritten.txt', 'rewritten.txt', 'same.txt'])
  })

  it('sees every file dropped as many watchers start at once', async () => {
    const changed = new Set<string>()
    const targets = Array.from({ length: 10 }, folder)
    for (const dir of targets) {
      open.push(watchFolder(dir, { debounceMs: 5, onChange: file => changed.add(file) }))
      fs.writeFileSync(path.join(dir, 'dropped.txt'), 'x')
    }
    const expected = targets.map(dir => path.join(dir, 'dropped.txt'))
    expect(await until(() => expected.every(file => changed.has(file)))).toBe(true)
  }, 20_000)

  it('says nothing once closed, the catch-up included', async () => {
    const dir = folder()
    const changed: string[] = []
    const watcher = watchFolder(dir, { debounceMs: 20, settleMs: 20, onChange: file => changed.push(file) })
    fs.writeFileSync(path.join(dir, 'late.txt'), 'x')
    watcher.close()
    await Bun.sleep(150)
    expect(changed).toEqual([])
  })
})
