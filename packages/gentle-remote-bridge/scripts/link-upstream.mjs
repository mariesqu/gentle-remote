// Links this package's node_modules to the pinned Gentle Shell checkout's, which the e2e
// test uses for the real pi runtime (@earendil-works/pi-coding-agent, pi-ai) and the real
// Gentle AI extension, read-only, exactly as EPIC-0B spike 4 did.
// Prerequisite: spikes/.upstream/gentle-shell exists (see spikes/README.md). Never replaces an existing node_modules.
import { existsSync, lstatSync, symlinkSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const target = here("../../../spikes/.upstream/gentle-shell/node_modules");
const link = here("../node_modules");

if (!existsSync(target)) {
	console.error(`missing ${target}: check out the pinned Gentle Shell (spikes/README.md) first`);
	process.exit(1);
}
try {
	lstatSync(link);
	console.log("node_modules already present; left unchanged");
} catch {
	symlinkSync("../../spikes/.upstream/gentle-shell/node_modules", link);
	console.log("linked node_modules -> spikes/.upstream/gentle-shell/node_modules");
}
