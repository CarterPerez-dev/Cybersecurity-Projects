// ===================
// ©AngelaMos | 2026
// zod.ts
//
// Zod, told not to write functions of its own
//
// It would compile every schema to code with new Function. The policy of the
// pages forbids that, and the browser reports each attempt. A schema looks at
// the setting when it is made, so import z from here and not from zod.
//
// Connects to:
//   error.ts, event.ts, token.ts - build their schemas with it
//   prod.nginx - has the policy
// ===================

import { z } from 'zod'

z.config({ jitless: true })

export { z }
