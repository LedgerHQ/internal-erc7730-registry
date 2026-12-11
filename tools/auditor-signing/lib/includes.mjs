// ERC-7730 `includes` resolution, which ERC-8176 requires before hashing: the hash covers the
// descriptor's effective content, so it changes whenever an included file changes. A port of
// clearsig's resolver (clearsig/_includes.py), so that both compute the same hash:
//
// - the two files are deep-merged, and the including file wins on a conflicting key,
// - `fields` arrays are merged by `path`: entries sharing a `path` are merged (including file
//   wins), the others are appended,
// - the `includes` key is dropped.
//
// Only local paths are resolved, and every include must stay inside the root (the repository),
// symlinks followed.

import fs from "node:fs";
import path from "node:path";

const MAX_INCLUDE_DEPTH = 32;
const URI_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isInside = (file, root) => {
  const rel = path.relative(root, file);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

/**
 * The descriptor with every `includes` merged in, recursively. `baseDir` is the directory of the
 * descriptor file, which relative includes start from. The input is not modified.
 */
export function resolveIncludes(descriptor, baseDir, root) {
  if (!isObject(descriptor)) throw new Error("an ERC-7730 descriptor is a JSON object");
  return resolve(descriptor, baseDir, fs.realpathSync(root), new Set(), 0);
}

function resolve(descriptor, baseDir, root, seen, depth) {
  const { includes, ...own } = structuredClone(descriptor);
  if (!Object.hasOwn(descriptor, "includes")) return own;

  if (depth >= MAX_INCLUDE_DEPTH) throw new Error(`the includes chain exceeds ${MAX_INCLUDE_DEPTH} levels`);
  if (typeof includes !== "string" || includes === "" || includes.includes("\0")) {
    throw new Error(`'includes' must be a non-empty path, got ${JSON.stringify(includes)}`);
  }
  if (URI_SCHEME.test(includes)) throw new Error(`'includes' of a URI is not supported: ${includes}`);

  const lexical = path.resolve(baseDir, includes);
  const file = fs.existsSync(lexical) ? fs.realpathSync(lexical) : lexical;
  if (!isInside(file, root)) throw new Error(`'includes' leaves the repository: ${includes}`);
  if (seen.has(file)) throw new Error(`circular includes at ${file}`);

  const included = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!isObject(included)) throw new Error(`${file}: an included descriptor is a JSON object`);
  const base = resolve(included, path.dirname(file), root, new Set([...seen, file]), depth + 1);
  return merge(own, base);
}

// An own data property, even for a JSON key such as "__proto__", which `obj[key] = value` would
// turn into a prototype change instead.
const setKey = (obj, key, value) =>
  Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });

/** Deep merge of `overlay` (the including file, which wins) over `base`. */
function merge(overlay, base) {
  if (!isObject(overlay) || !isObject(base)) return overlay;
  const merged = { ...base };
  for (const [key, value] of Object.entries(overlay)) {
    if (!Object.hasOwn(merged, key)) setKey(merged, key, value);
    else if (key === "fields" && Array.isArray(value) && Array.isArray(merged[key])) {
      setKey(merged, key, mergeFields(value, merged[key]));
    } else setKey(merged, key, merge(value, merged[key]));
  }
  return merged;
}

const fieldPath = (entry) => (isObject(entry) && entry.path !== undefined && entry.path !== null ? entry.path : null);

/** A `fields` array indexed by `path`. Duplicates are refused: ERC-7730 leaves their merge undefined. */
function indexByPath(entries, which) {
  const index = new Map();
  entries.forEach((entry, i) => {
    const key = fieldPath(entry);
    if (key === null) return;
    const id = JSON.stringify(key);
    if (index.has(id)) throw new Error(`duplicate fields path ${id} in the ${which} descriptor`);
    index.set(id, i);
  });
  return index;
}

function mergeFields(overlay, base) {
  const merged = [...base];
  const baseIndex = indexByPath(base, "included");
  indexByPath(overlay, "including");
  for (const entry of overlay) {
    const key = fieldPath(entry);
    const i = key === null ? undefined : baseIndex.get(JSON.stringify(key));
    if (i === undefined) merged.push(entry);
    else merged[i] = merge(entry, merged[i]);
  }
  return merged;
}
