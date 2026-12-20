/**
 * Naming hosts in a list. A list that names many hosts reads every host's name once rather than
 * once per row, and a row whose host has since been removed still names something: its id.
 */

export interface HostLabel {
  name: string
  platform: string
}

/** Every host's name and platform, by host id. */
export function hostLabels(): Map<number, HostLabel> {
  const labels = new Map<number, HostLabel>()
  for (const h of db.selectFrom('hosts').select(['id', 'name', 'platform']).get() as Array<{ id: unknown, name: unknown, platform: unknown }>)
    labels.set(Number(h.id), { name: String(h.name), platform: String(h.platform) })
  return labels
}

/** The name of host `hostId`, or `host-<id>` when it is no longer enrolled. */
export function hostName(labels: ReadonlyMap<number, { name: string }>, hostId: number): string {
  return labels.get(hostId)?.name ?? `host-${hostId}`
}
