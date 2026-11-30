// SPDX-License-Identifier: MIT OR Apache-2.0
// The client side of {{name}}: runs in the player's client. Never trust it on the server: everything it sends is
// checked there again.
import { log, net, on } from "@vn/client";
import { Greeting, Hello } from "@gen/{{name}}";

net.on(Greeting, (greeting) => {
    log.info(greeting.text);
});

on("resource.start", () => {
    net.emit(Hello, { name: "player" });
});
