// ===================
// © AngelaMos | 2025
// NotFound.tsx
//
// 404 Not Found page
//
// Shown for every path that has no route, with a button that leads to the home
// page. The path may be one that cannot be decoded. The component A of the router
// fails on those, so the button is inside a plain link, and a click on it still
// goes through the router.
//
// Connects to:
//   App.tsx - the route *
//   Button.tsx - the button
// ===================

import type { JSX } from 'solid-js'
import { Button } from '../components/UI'

export default function NotFound(): JSX.Element {
  return (
    <div class="min-h-screen flex flex-col items-center justify-center bg-black p-4">
      <div class="text-center">
        <h1 class="font-pixel text-6xl text-orange mb-4">404</h1>

        <p class="font-pixel text-sm text-white mb-2">PAGE NOT FOUND</p>

        <p class="font-pixel text-[10px] text-gray mb-8">
          THE PAGE YOU ARE LOOKING FOR DOES NOT EXIST
        </p>

        <a href="/">
          <Button variant="primary" size="lg">
            GO HOME
          </Button>
        </a>
      </div>
    </div>
  )
}
