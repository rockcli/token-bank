/**
 * RFC 8785 (JSON Canonicalization Scheme, JCS) serializer.
 */

function compareUtf16CodeUnits(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

function resolveToJson(value: unknown, ancestors: Set<object>): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  const candidate = value as { toJSON?: unknown };
  if (typeof candidate.toJSON !== "function") {
    return value;
  }
  if (ancestors.has(value)) {
    throw new TypeError("Cannot canonicalize circular structure");
  }
  ancestors.add(value);
  try {
    return (candidate as { toJSON: () => unknown }).toJSON();
  } finally {
    ancestors.delete(value);
  }
}

function serializeValue(value: unknown, ancestors: Set<object>): string {
  const resolved = resolveToJson(value, ancestors);

  if (resolved === null) {
    return "null";
  }

  switch (typeof resolved) {
    case "boolean":
      return resolved ? "true" : "false";
    case "number": {
      if (!Number.isFinite(resolved)) {
        throw new TypeError(`Cannot canonicalize non-finite number: ${String(resolved)}`);
      }
      if (resolved === 0) {
        return "0";
      }
      return JSON.stringify(resolved);
    }
    case "string":
      return JSON.stringify(resolved);
    case "undefined":
    case "bigint":
    case "function":
    case "symbol":
      throw new TypeError(`Cannot canonicalize unsupported type: ${typeof resolved}`);
    case "object": {
      if (resolved instanceof Number || resolved instanceof String || resolved instanceof Boolean) {
        return serializeValue(resolved.valueOf(), ancestors);
      }

      if (ancestors.has(resolved)) {
        throw new TypeError("Cannot canonicalize circular structure");
      }

      ancestors.add(resolved);
      try {
        if (Array.isArray(resolved)) {
          const serializedItems: string[] = [];
          for (let i = 0; i < resolved.length; i += 1) {
            const rawItem = resolved[i];
            if (rawItem === undefined) {
              serializedItems.push("null");
              continue;
            }
            const resolvedItem = resolveToJson(rawItem, ancestors);
            if (resolvedItem === undefined) {
              serializedItems.push("null");
              continue;
            }
            serializedItems.push(serializeValue(resolvedItem, ancestors));
          }
          return `[${serializedItems.join(",")}]`;
        }

        const record = resolved as Record<string, unknown>;
        const keys = Object.keys(record).sort(compareUtf16CodeUnits);
        const serializedEntries: string[] = [];
        for (const key of keys) {
          const rawProp = record[key];
          if (rawProp === undefined) {
            continue;
          }
          const resolvedProp = resolveToJson(rawProp, ancestors);
          if (resolvedProp === undefined) {
            continue;
          }
          serializedEntries.push(`${JSON.stringify(key)}:${serializeValue(resolvedProp, ancestors)}`);
        }
        return `{${serializedEntries.join(",")}}`;
      } finally {
        ancestors.delete(resolved);
      }
    }
    default:
      throw new TypeError(`Cannot canonicalize unsupported type: ${typeof resolved}`);
  }
}

/**
 * Serializes a JSON-compatible value into deterministic RFC 8785 (JCS) canonical JSON.
 */
export function canonicalJson(value: unknown): string {
  return serializeValue(value, new Set<object>());
}
