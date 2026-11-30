// SPDX-License-Identifier: MIT OR Apache-2.0
// Pure code shared by every side: no host calls, only `@vn/shared` and relative imports (lint VNTS2007).

/** The text the server sends back. */
export function greetingText(name: string): string {
    return `Hello, ${name}! This is {{name}}.`;
}
