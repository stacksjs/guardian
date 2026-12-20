/**
 * Text matching in SQL that means the same thing in SQLite and Postgres.
 */

/**
 * A LIKE pattern matching `text` anywhere, ignoring case, with LIKE's own wildcards in it taken
 * literally. Compare it to `lower(column)` with `ESCAPE '\'`.
 */
export function containsPattern(text: string): string {
  return `%${text.toLowerCase().replace(/[\\%_]/g, c => `\\${c}`)}%`
}
