// Cuts a release: builds and tests this checkout, tags HEAD as v<package.json version> and
// opens a draft GitHub release carrying seedstore.skb and bundle-policy.json, for review and
// publish. The bundle is signed here by seedstore-author.key, so there is no workflow.
//
// It refuses unless this tree and the sibling seedkernel are clean, the tests pass and the
// bundle's author is the one bundle-policy.json names. The notes name the seedkernel it was
// built with, the oldest a native node may run it on.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const kernel = resolve(root, "../../seedkernel");
const tag = "v" + JSON.parse(readFileSync(resolve(root, "package.json"), "utf8")).version;
const run = (cmd, ...args) => execFileSync(cmd, args, { cwd: root, stdio: "inherit", shell: process.platform === "win32" && cmd === "npm" });
const read = (cwd, ...args) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();

if (read(root, "status", "--porcelain", "--untracked-files=no")) throw new Error("working tree is not clean; commit first");
if (read(kernel, "status", "--porcelain", "--untracked-files=no")) throw new Error("../seedkernel is not clean; the bundle must be built from a commit");
const kernelVersion = read(kernel, "describe", "--tags");
// Only a published tag is binding: a local one left by a failed run is moved to HEAD.
const published = read(root, "ls-remote", "origin", `refs/tags/${tag}`).split("\t")[0];
if (published && published !== read(root, "rev-parse", "HEAD")) throw new Error(`${tag} is already published on another commit`);

run("npm", "test"); // builds and signs bundle/seedstore.skb

const { loadCrypto } = await import("seedkernel-wasm");
const { verifyBundle } = await import("seedkernel-wasm/bundle");
const bundle = verifyBundle(await loadCrypto(), readFileSync(resolve(root, "bundle/seedstore.skb")));
const author = Buffer.from(bundle.author).toString("hex");
const policy = JSON.parse(readFileSync(resolve(root, "bundle-policy.json"), "utf8"));
if (!policy.authors.includes(author)) throw new Error(`the bundle is signed by ${author}, which bundle-policy.json does not name; build with the published seedstore-author.key`);

const notes = `Built with seedkernel ${kernelVersion}. \`seedstore.skb\` is bundle version ${bundle.manifest.version}, signed by author \`${author}\`, which \`bundle-policy.json\` names. A native node runs it with a seedkernel binary from that release or later:

\`\`\`sh
seedkernel --policy bundle-policy.json --bundle seedstore.skb --local-config holder.json --dir ./data --key ./node.key --listen 0.0.0.0:7401
\`\`\`
`;
run("git", "tag", "-f", tag);
run("git", "push", "origin", tag);
run("gh", "release", "create", tag, "--draft", "--verify-tag", "--title", tag, "--notes", notes, "--generate-notes",
  "bundle/seedstore.skb", "bundle-policy.json");
console.log(`\n${tag}: draft release created; review and publish it (gh release view ${tag} --web)`);
