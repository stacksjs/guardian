// The framework's own User model, which operators sign in as. Re-exported so it is part of
// Guardian's schema (an app with its own app/Models does not get the framework's) and the
// Postgres corpus creates its table, while it stays the framework's model, fixes included.
export { default } from '@stacksjs/defaults/app/Models/User'
