import pkg from '../package.json' with { type: 'json' }

/**
 * Guardian's own version: what the CLI prints, the agent reports at enrolment and in every
 * heartbeat, and the exports name as their tool. It is read from this package's manifest, so a
 * release changes it in one place.
 */
export const GUARDIAN_VERSION: string = pkg.version
