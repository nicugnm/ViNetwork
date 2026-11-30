// SPDX-License-Identifier: MIT OR Apache-2.0
// A client resource in TypeScript against the generated SDK (@vn/client), compiled to Luau by vn-tsc (test fixture
// of vn-client-core).
import * as vn from "@vn/client";

class Greeter {
    constructor(private readonly who: string) {}
    greet(n: number): string {
        return `hello ${this.who} #${n}`;
    }
}

vn.on("resource.start", () => {
    const parts = [1, 2, 3].map((x) => x * 7);
    const sum = parts.reduce((a, b) => a + b, 0);
    vn.log.info(`${new Greeter("ts").greet(parts.length)} sum=${sum}`);
});
