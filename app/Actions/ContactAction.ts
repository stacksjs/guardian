import { Action } from '@stacksjs/actions/runtime'
import { HttpError } from '@stacksjs/error-handling'

/**
 * There is no contact form: this replaces the framework's `ContactAction`, which `POST
 * /api/contact` resolves to in every app, whatever its marketing setting says.
 *
 * The framework's version mails whatever a visitor posts to the team inbox, with the visitor's
 * address as Reply-To, five times a minute per address. On a security product's server that is a
 * channel for anyone to put convincing mail in front of the people who run the fleet, and Guardian
 * has no page that posts to it.
 *
 * `skipCsrf` so the answer is the 404 a closed route gives, not a CSRF refusal that suggests the
 * route would work with a token. Nothing is read, written or sent.
 */
export default new Action({
  name: 'ContactAction',
  description: 'There is no contact form',
  method: 'POST',
  skipCsrf: true,

  handle() {
    throw new HttpError(404, 'Not Found')
  },
})
