#!/usr/bin/env node
// Check auditor attestations: node tools/auditor-signing/check-sigs.mjs [registry/.../sigs/<file>.json ...]
// Without arguments, it checks every attestation of the registry. Exits with 1 on any problem.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkAttestation, listAttestationFiles } from "./lib/check.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const inGitHub = process.env.GITHUB_ACTIONS === "true";

const args = process.argv.slice(2).map((file) => path.relative(repoRoot, path.resolve(file)).split(path.sep).join("/"));
// A deleted file has nothing left to check.
const files = args.length > 0 ? args.filter((file) => fs.existsSync(path.join(repoRoot, file))) : listAttestationFiles(repoRoot);

let failed = 0;
for (const file of files) {
  const problems = await checkAttestation(repoRoot, file);
  if (problems.length === 0) continue;
  failed += 1;
  for (const problem of problems) {
    console.log(inGitHub ? `::error file=${file},line=1::${problem}` : `${file}: ${problem}`);
  }
}
console.log(`${files.length} attestation(s) checked, ${failed} with problems.`);
process.exitCode = failed > 0 ? 1 : 0;
