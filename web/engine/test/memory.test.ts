// How large a file the engine reads before it runs out of memory.
//
// The module's runtime asks for memory by doubling what it has, and stops
// when a doubling is refused. WebAssembly's memory ends at 65,536 pages of
// 64 KB, so what the engine can use is the last doubling under that end,
// which its size at the start decides (web/wasm/target.json). From the
// toolchain's own 20 pages it was 2,560 MB, and an account of 1,200 roles,
// each trusting sixteen partners, was read or not by chance.
//
// A tab that gives one module under 16 MB does not start this engine, which
// started at 20 pages before. No device or browser that holds a module to
// so little is known to us; none was searched for.
import { doesNotThrow, ok, strictEqual } from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { loadEngine } from "../engine.ts";

if (!process.env.CLOUDARQ_WASM) {
	throw new Error("CLOUDARQ_WASM is not set: these tests need the engine built as WebAssembly, which web/engine/build.sh builds and passes in");
}
const module = await WebAssembly.compile(readFileSync(new URL(process.env.CLOUDARQ_WASM, new URL("../../../", import.meta.url))));

const PAGE = 65_536;
const PAGES_AT_MOST = 65_536;
/** 16 MB: more than this at the start, a tab that gives a module little refuses the engine before it reads anything. */
const START_AT_MOST = 256;

// partners is an account of `roles` roles, each trusting the same sixteen
// partners' accounts under an external ID of its own.
const partners = (roles: number) => new TextEncoder().encode(JSON.stringify({
	format: "cloudarq.collect/v1", provider: "aws", account: "123456789012", partition: "aws",
	pages: [{
		Roles: Array.from({ length: roles }, (_, i) => ({
			RoleName: `role-${i}`, Arn: `arn:aws:iam::123456789012:role/role-${i}`,
			AssumeRolePolicyDocument: JSON.stringify({
				Version: "2012-10-17",
				Statement: Array.from({ length: 16 }, (_, p) => ({
					Effect: "Allow", Principal: { AWS: `arn:aws:iam::${210000000000 + p}:root` }, Action: "sts:AssumeRole",
					Condition: { StringEquals: { "sts:ExternalId": `partner-${p}-role-${i}` } },
				})),
			}),
		})),
	}],
	refused: [], limits: [],
}));

test("the engine's last doubling reaches the end of what a browser gives a module", async () => {
	const engine = await loadEngine(module, { memoryBound: Infinity });
	const start = engine.memoryBytes() / PAGE;
	ok(start <= START_AT_MOST, `the engine starts at ${start} pages, past the ${START_AT_MOST} it may ask for before it reads anything`);
	let last = start;
	while (last * 2 <= PAGES_AT_MOST) last *= 2;
	ok(last > PAGES_AT_MOST * 0.99, `the engine starts at ${start} pages, so its last doubling ends at ${last} of the ${PAGES_AT_MOST} a module may have, and the rest is never asked for`);
	// at the end itself the heap's last address is 2³², which wraps to 0
	ok(last < PAGES_AT_MOST, `the engine's last doubling ends at ${last} pages, where its heap's end no longer fits an address`);

	// the module itself allows it: a maximum of its own, under that end, would refuse the last doubling
	const imports: Record<string, Record<string, () => number>> = {};
	for (const { module: from, name } of WebAssembly.Module.imports(module)) (imports[from] ??= {})[name] = () => 0;
	const bare = (await WebAssembly.instantiate(module, imports)).exports.memory as WebAssembly.Memory;
	doesNotThrow(() => bare.grow(last - start), `the last doubling, to ${last} pages, was refused: by a maximum in the module, or by this machine or Node`);

	// and the runtime does double: every size it is seen at is one of these
	const sizes = new Set([start]);
	for (const roles of [20, 100]) {
		strictEqual(JSON.parse(engine.findings(partners(roles), "")).roles.length, roles);
		sizes.add(engine.memoryBytes() / PAGE);
	}
	ok(sizes.size > 1, "the memory never grew, so nothing was seen of how it does");
	for (const size of sizes) ok(Number.isInteger(Math.log2(size / start)), `the engine holds ${size} pages, no doubling of the ${start} it started at`);
});
