// SPDX-License-Identifier: MIT OR Apache-2.0
// The sim side of {{name}}: runs on the cell workers that host the players' entities (server-authoritative).
import { log, net, on } from "@vn/sim";
import { Greeting, Hello } from "@gen/{{name}}";
import { greetingText } from "../shared/greeting";

on("resource.start", (info) => {
    log.info(info.reloaded ? "{{name}} reloaded" : "{{name}} started");
});

// The payload was validated against schema.wit (shape, max-len, rate) before this handler runs. Validation is not
// authorization: decide here whether this player may do what the event asks. A greeting needs no permission.
net.on(Hello, (player, hello) => {
    net.emitTo(player, Greeting, { text: greetingText(hello.name) });
});
