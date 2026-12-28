#!/usr/bin/env python3
"""Embedded pure-JS audit engine template and compactor for Offline Audit Explorer v8.

Pure Python standard library (Python 3.9-3.13 compatible). Imports only
:mod:`explorer_compaction` (zero dependency on :mod:`explorer_assets`,
:mod:`explorer_inspector_engine`, :mod:`explorer_report_inspector`, or
:mod:`explorer_bundle_oracle`).

Owns :data:`AUDIT_ENGINE_JS_TEMPLATE` (strict JSON parser, ``audit.py`` /
``queue_lifecycle.py`` browser mirrors, ``staffingSlaSatisfied()``, and lossless
``unpackExplorerData()``) and single-source :func:`compact_base_engine_js`.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

import explorer_compaction

__all__ = [
    "AUDIT_ENGINE_JS_TEMPLATE",
    "compact_base_engine_js",
]


AUDIT_ENGINE_JS_TEMPLATE = r"""      // BEGIN_AUDIT_ENGINE
      const AUDIT_SCHEMA_ID = "synthetic-aerial-handoffs/1";
      const AUDIT_MAX_MINUTE = 10080;
      const AUDIT_MAX_LOG_BYTES = 1000000;
      const AUDIT_MAX_INT_DIGITS = 4300;
      const AUDIT_MAX_JSON_DEPTH = 64;
      const AUDIT_MAX_JSON_NODES = 100000;
      const AUDIT_MAX_CONTAINER_ENTRIES = 20000;
      const AUDIT_ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
      const AUDIT_DWELL_REASONS = [
        "overdue",
        "unconfirmed",
        "missing_prerequisite_handoff",
        "handoff_before_prerequisite",
        "unconfirmed_prerequisite"
      ];

      class StrictJsonError extends Error {
        constructor(message, kind) {
          super(message);
          this.name = "StrictJsonError";
          this.kind = kind;
        }
      }

      class AuditValidationError extends Error {
        constructor(message) {
          super(message);
          this.name = "AuditValidationError";
        }
      }

      function _hasOwn(obj, key) {
        return Object.prototype.hasOwnProperty.call(obj, key);
      }

      function _escapeJsonPointer(token) {
        return String(token).replace(/~/g, "~0").replace(/\//g, "~1");
      }

      function _scanJsonStructure(text) {
        let depth = 0;
        let nodes = 1;
        const stack = [];
        let inString = false;
        let escaped = false;
        for (let i = 0; i < text.length; i++) {
          const ch = text.charCodeAt(i);
          if (inString) {
            if (escaped) {
              escaped = false;
            } else if (ch === 92) { // '\\'
              escaped = true;
            } else if (ch === 34) { // '"'
              inString = false;
            }
            continue;
          }
          if (ch === 34) {
            inString = true;
          } else if (ch === 123 || ch === 91) { // '{' or '['
            depth += 1;
            nodes += 1;
            stack.push(1);
            if (depth > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError(
                "malformed JSON: nesting depth " + depth + " is above the " + AUDIT_MAX_JSON_DEPTH + " depth limit",
                "max_depth"
              );
            }
          } else if (ch === 125 || ch === 93) { // '}' or ']'
            if (depth > 0) depth -= 1;
            if (stack.length > 0) stack.pop();
          } else if (ch === 44) { // ','
            nodes += 1;
            if (stack.length > 0) {
              stack[stack.length - 1] += 1;
              if (stack[stack.length - 1] > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError(
                  "JSON container holds more than " + AUDIT_MAX_CONTAINER_ENTRIES + " entries",
                  "max_entries"
                );
              }
            }
          } else if (ch === 58) { // ':'
            nodes += 1;
          }
          if (nodes > AUDIT_MAX_JSON_NODES) {
            throw new StrictJsonError(
              "JSON document holds more than " + AUDIT_MAX_JSON_NODES + " nodes",
              "max_nodes"
            );
          }
        }
      }

      function parseStrictJsonBytes(inputBytes, maxBytes) {
        const limit = maxBytes === undefined ? AUDIT_MAX_LOG_BYTES : maxBytes;
        let bytes;
        if (inputBytes instanceof Uint8Array) {
          bytes = inputBytes;
        } else if (inputBytes instanceof ArrayBuffer) {
          bytes = new Uint8Array(inputBytes);
        } else if (ArrayBuffer.isView(inputBytes)) {
          bytes = new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength);
        } else {
          throw new StrictJsonError("input must be a Uint8Array or ArrayBuffer", "invalid_json");
        }

        if (bytes.byteLength > limit) {
          throw new StrictJsonError(
            "input is " + bytes.byteLength + " bytes, above the " + limit + "-byte limit",
            "too_large"
          );
        }

        let text;
        try {
          text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch (err) {
          throw new StrictJsonError("invalid UTF-8 byte sequence", "invalid_utf8");
        }

        _scanJsonStructure(text);

        const len = text.length;
        let pos = 0;
        const floatMarkers = new Set();

        function skipWs() {
          while (pos < len) {
            const c = text.charCodeAt(pos);
            if (c === 32 || c === 9 || c === 10 || c === 13) {
              pos += 1;
            } else {
              break;
            }
          }
        }

        function parseString() {
          if (pos >= len || text.charCodeAt(pos) !== 34) {
            throw new StrictJsonError("expected '\"' at offset " + pos, "invalid_json");
          }
          pos += 1;
          let out = "";
          let chunkStart = pos;
          while (pos < len) {
            const c = text.charCodeAt(pos);
            if (c === 34) {
              out += text.slice(chunkStart, pos);
              pos += 1;
              return out;
            }
            if (c < 0x20) {
              throw new StrictJsonError("unescaped control character in JSON string", "invalid_json");
            }
            if (c === 92) {
              out += text.slice(chunkStart, pos);
              pos += 1;
              if (pos >= len) {
                throw new StrictJsonError("unterminated escape sequence in JSON string", "invalid_json");
              }
              const esc = text.charCodeAt(pos);
              pos += 1;
              if (esc === 34) out += '"';
              else if (esc === 92) out += "\\";
              else if (esc === 47) out += "/";
              else if (esc === 98) out += "\b";
              else if (esc === 102) out += "\f";
              else if (esc === 110) out += "\n";
              else if (esc === 114) out += "\r";
              else if (esc === 116) out += "\t";
              else if (esc === 117) {
                if (pos + 4 > len) {
                  throw new StrictJsonError("incomplete \\uXXXX escape in JSON string", "invalid_json");
                }
                let code = 0;
                for (let k = 0; k < 4; k++) {
                  const h = text.charCodeAt(pos + k);
                  let d = -1;
                  if (h >= 48 && h <= 57) d = h - 48;
                  else if (h >= 65 && h <= 70) d = h - 55;
                  else if (h >= 97 && h <= 102) d = h - 87;
                  if (d < 0) {
                    throw new StrictJsonError("invalid hex digit in \\uXXXX escape", "invalid_json");
                  }
                  code = (code << 4) | d;
                }
                pos += 4;
                out += String.fromCharCode(code);
              } else {
                throw new StrictJsonError("invalid escape character in JSON string", "invalid_json");
              }
              chunkStart = pos;
            } else {
              pos += 1;
            }
          }
          throw new StrictJsonError("unterminated JSON string", "invalid_json");
        }

        function parseNumber(path) {
          const start = pos;
          if (text.charCodeAt(pos) === 45) { // '-'
            pos += 1;
            if (text.startsWith("Infinity", pos)) {
              throw new StrictJsonError("nonstandard JSON number: -Infinity", "nonfinite_number");
            }
            if (pos >= len) {
              throw new StrictJsonError("unexpected end of JSON number", "invalid_json");
            }
          }
          const c0 = text.charCodeAt(pos);
          if (c0 === 48) { // '0'
            pos += 1;
            if (pos < len) {
              const next = text.charCodeAt(pos);
              if (next >= 48 && next <= 57) {
                throw new StrictJsonError("leading zeros are not allowed in JSON numbers", "invalid_json");
              }
            }
          } else if (c0 >= 49 && c0 <= 57) { // '1'..'9'
            pos += 1;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
          } else {
            throw new StrictJsonError("malformed JSON number at offset " + start, "invalid_json");
          }

          let isFloat = false;
          if (pos < len && text.charCodeAt(pos) === 46) { // '.'
            isFloat = true;
            pos += 1;
            const fracStart = pos;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
            if (pos === fracStart) {
              throw new StrictJsonError("missing fractional digits in JSON number", "invalid_json");
            }
          }
          if (pos < len && (text.charCodeAt(pos) === 101 || text.charCodeAt(pos) === 69)) { // 'e'/'E'
            isFloat = true;
            pos += 1;
            if (pos < len && (text.charCodeAt(pos) === 43 || text.charCodeAt(pos) === 45)) {
              pos += 1;
            }
            const expStart = pos;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
            if (pos === expStart) {
              throw new StrictJsonError("missing exponent digits in JSON number", "invalid_json");
            }
          }

          const token = text.slice(start, pos);
          if (!isFloat) {
            const digits = token.charCodeAt(0) === 45 ? token.length - 1 : token.length;
            if (digits > AUDIT_MAX_INT_DIGITS) {
              throw new StrictJsonError(
                "integer literal has " + digits + " digits, above " + AUDIT_MAX_INT_DIGITS,
                "int_digits"
              );
            }
            if (digits <= 15) {
              const num = Number(token);
              return num === 0 ? 0 : num;
            }
            const big = BigInt(token);
            if (big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)) {
              const n = Number(big);
              return n === 0 ? 0 : n;
            }
            return big;
          }

          const fval = Number(token);
          if (!Number.isFinite(fval)) {
            throw new StrictJsonError("nonfinite JSON number: " + token, "nonfinite_number");
          }
          floatMarkers.add(path);
          return fval;
        }

        function parseValue(path, depth) {
          skipWs();
          if (pos >= len) {
            throw new StrictJsonError("unexpected end of JSON input", "invalid_json");
          }
          const c = text.charCodeAt(pos);
          if (c === 123) { // '{'
            if (depth + 1 > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError("JSON nesting exceeds depth limit", "max_depth");
            }
            pos += 1;
            skipWs();
            const obj = Object.create(null);
            const seen = new Set();
            if (pos < len && text.charCodeAt(pos) === 125) {
              pos += 1;
              return obj;
            }
            let count = 0;
            while (true) {
              skipWs();
              if (pos >= len || text.charCodeAt(pos) !== 34) {
                throw new StrictJsonError("expected object property name at offset " + pos, "invalid_json");
              }
              const key = parseString();
              if (seen.has(key)) {
                throw new StrictJsonError("duplicate JSON object key: " + JSON.stringify(key), "duplicate_key");
              }
              seen.add(key);
              count += 1;
              if (count > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError("JSON object exceeds entry bound", "max_entries");
              }
              skipWs();
              if (pos >= len || text.charCodeAt(pos) !== 58) {
                throw new StrictJsonError("expected ':' after object key at offset " + pos, "invalid_json");
              }
              pos += 1;
              const childPath = path + "/" + _escapeJsonPointer(key);
              obj[key] = parseValue(childPath, depth + 1);
              skipWs();
              if (pos >= len) {
                throw new StrictJsonError("unterminated JSON object", "invalid_json");
              }
              const sep = text.charCodeAt(pos);
              if (sep === 125) {
                pos += 1;
                return obj;
              }
              if (sep !== 44) {
                throw new StrictJsonError("expected ',' or '}' in JSON object at offset " + pos, "invalid_json");
              }
              pos += 1;
            }
          }
          if (c === 91) { // '['
            if (depth + 1 > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError("JSON nesting exceeds depth limit", "max_depth");
            }
            pos += 1;
            skipWs();
            const arr = [];
            if (pos < len && text.charCodeAt(pos) === 93) {
              pos += 1;
              return arr;
            }
            let idx = 0;
            while (true) {
              if (idx + 1 > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError("JSON array exceeds entry bound", "max_entries");
              }
              arr.push(parseValue(path + "/" + idx, depth + 1));
              idx += 1;
              skipWs();
              if (pos >= len) {
                throw new StrictJsonError("unterminated JSON array", "invalid_json");
              }
              const sep = text.charCodeAt(pos);
              if (sep === 93) {
                pos += 1;
                return arr;
              }
              if (sep !== 44) {
                throw new StrictJsonError("expected ',' or ']' in JSON array at offset " + pos, "invalid_json");
              }
              pos += 1;
            }
          }
          if (c === 34) return parseString();
          if (c === 45 || (c >= 48 && c <= 57)) return parseNumber(path);
          if (text.startsWith("true", pos)) {
            pos += 4;
            return true;
          }
          if (text.startsWith("false", pos)) {
            pos += 5;
            return false;
          }
          if (text.startsWith("null", pos)) {
            pos += 4;
            return null;
          }
          if (text.startsWith("NaN", pos)) {
            throw new StrictJsonError("nonstandard JSON number: NaN", "nonfinite_number");
          }
          if (text.startsWith("Infinity", pos)) {
            throw new StrictJsonError("nonstandard JSON number: Infinity", "nonfinite_number");
          }
          throw new StrictJsonError("malformed JSON value at offset " + pos, "invalid_json");
        }

        const value = parseValue("", 0);
        skipWs();
        if (pos !== len) {
          throw new StrictJsonError("unexpected trailing data at offset " + pos, "invalid_json");
        }
        return { value: value, floatMarkers: floatMarkers };
      }

      const _SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
      ]);

      function sha256Hex(inputBytes) {
        const bytes = inputBytes instanceof Uint8Array
          ? inputBytes
          : (inputBytes instanceof ArrayBuffer
            ? new Uint8Array(inputBytes)
            : new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength));
        const byteLen = bytes.length;
        const paddedLen = Math.ceil((byteLen + 9) / 64) * 64;
        const padded = new Uint8Array(paddedLen);
        padded.set(bytes, 0);
        padded[byteLen] = 0x80;
        const bitLenHi = Math.floor(byteLen / 0x20000000);
        const bitLenLo = (byteLen << 3) >>> 0;
        const view = new DataView(padded.buffer);
        view.setUint32(paddedLen - 8, bitLenHi, false);
        view.setUint32(paddedLen - 4, bitLenLo, false);

        let h0 = 0x6a09e667;
        let h1 = 0xbb67ae85;
        let h2 = 0x3c6ef372;
        let h3 = 0xa54ff53a;
        let h4 = 0x510e527f;
        let h5 = 0x9b05688c;
        let h6 = 0x1f83d9ab;
        let h7 = 0x5be0cd19;
        const w = new Uint32Array(64);

        for (let off = 0; off < paddedLen; off += 64) {
          for (let i = 0; i < 16; i++) {
            w[i] = view.getUint32(off + i * 4, false);
          }
          for (let i = 16; i < 64; i++) {
            const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
            const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
          }
          let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
          for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + t1) >>> 0;
            d = c; c = b; b = a; a = (t1 + t2) >>> 0;
          }
          h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
          h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }
        const words = [h0, h1, h2, h3, h4, h5, h6, h7];
        let hex = "";
        for (let i = 0; i < 8; i++) {
          hex += words[i].toString(16).padStart(8, "0");
        }
        return hex;
      }

      function _checkObjectFields(value, field, required, optional) {
        if (value === null || typeof value !== "object" || Array.isArray(value)) {
          throw new AuditValidationError(field + " must be an object");
        }
        const reqSet = new Set(required);
        const allowed = new Set(required);
        if (optional) {
          for (const k of optional) allowed.add(k);
        }
        const keys = Object.keys(value);
        const unknown = [];
        for (const k of keys) {
          if (!allowed.has(k)) unknown.push(k);
        }
        if (unknown.length > 0) {
          unknown.sort();
          throw new AuditValidationError(field + " has unknown fields: " + unknown.join(", "));
        }
        const missing = [];
        for (const k of reqSet) {
          if (!_hasOwn(value, k)) missing.push(k);
        }
        if (missing.length > 0) {
          missing.sort();
          throw new AuditValidationError(field + " is missing required fields: " + missing.join(", "));
        }
        return value;
      }

      function _checkArray(value, field) {
        if (!Array.isArray(value)) {
          throw new AuditValidationError(field + " must be an array");
        }
        return value;
      }

      function _checkIdentifier(value, field) {
        if (typeof value !== "string" || !AUDIT_ID_RE.test(value)) {
          throw new AuditValidationError(field + " must be a short anonymous identifier");
        }
        return value;
      }

      function _checkMinute(value, field, path, floatMarkers) {
        if (
          typeof value !== "number" ||
          !Number.isInteger(value) ||
          (floatMarkers && path && floatMarkers.has(path)) ||
          value < 0 ||
          value > AUDIT_MAX_MINUTE
        ) {
          throw new AuditValidationError(field + " must be a relative integer minute from 0 to 10080");
        }
        return value === 0 ? 0 : value;
      }

      function _checkDependencies(depsMap, windowsMap) {
        for (const entry of depsMap.entries()) {
          const jobId = entry[0];
          const prereqs = entry[1];
          for (const pre of prereqs) {
            if (!windowsMap.has(pre)) {
              throw new AuditValidationError(jobId + ": unknown prerequisite " + pre);
            }
            if (pre === jobId) {
              throw new AuditValidationError(jobId + ": a job cannot depend on itself");
            }
          }
        }
        // Kahn's topological cycle check matching Python graphlib.TopologicalSorter
        const indegree = new Map();
        const dependents = new Map();
        for (const jobId of windowsMap.keys()) {
          indegree.set(jobId, 0);
          dependents.set(jobId, []);
        }
        for (const entry of depsMap.entries()) {
          const jobId = entry[0];
          const prereqs = entry[1];
          indegree.set(jobId, prereqs.length);
          for (const pre of prereqs) {
            dependents.get(pre).push(jobId);
          }
        }
        const queue = [];
        for (const entry of indegree.entries()) {
          if (entry[1] === 0) queue.push(entry[0]);
        }
        let visited = 0;
        let head = 0;
        while (head < queue.length) {
          const curr = queue[head++];
          visited += 1;
          for (const dep of dependents.get(curr)) {
            const nextDeg = indegree.get(dep) - 1;
            indegree.set(dep, nextDeg);
            if (nextDeg === 0) queue.push(dep);
          }
        }
        if (visited !== windowsMap.size) {
          throw new AuditValidationError("cyclic job dependencies");
        }
      }

      function _auditScenarioInternal(scenario, asOf, floatMarkers, scPath, forUi) {
        _checkObjectFields(scenario, "scenario", ["id", "jobs", "handoffs"], []);
        const scenarioId = _checkIdentifier(scenario.id, "scenario ID");
        let checkedAsOf = null;
        if (asOf !== null && asOf !== undefined) {
          checkedAsOf = _checkMinute(asOf, "as_of", null, null);
        }
        const jobs = _checkArray(scenario.jobs, scenarioId + ": jobs");
        const handoffs = _checkArray(scenario.handoffs, scenarioId + ": handoffs");
        const windows = new Map();
        const deps = new Map();
        for (let i = 0; i < jobs.length; i++) {
          const job = jobs[i];
          const jPath = scPath !== null ? (scPath + "/jobs/" + i) : null;
          _checkObjectFields(job, "job at index " + i, ["id", "ready_minute", "due_minute"], ["depends_on"]);
          const jobId = _checkIdentifier(job.id, "job ID");
          if (windows.has(jobId)) {
            throw new AuditValidationError("duplicate job: " + jobId);
          }
          const ready = _checkMinute(job.ready_minute, "ready_minute", jPath !== null ? (jPath + "/ready_minute") : null, floatMarkers);
          const due = _checkMinute(job.due_minute, "due_minute", jPath !== null ? (jPath + "/due_minute") : null, floatMarkers);
          if (ready > due) {
            throw new AuditValidationError(jobId + ": ready minute follows the deadline");
          }
          windows.set(jobId, [ready, due]);
          const required = _hasOwn(job, "depends_on") ? job.depends_on : [];
          if (!Array.isArray(required)) {
            throw new AuditValidationError(jobId + ": depends_on must list prerequisite job IDs");
          }
          if (required.length > 0) {
            const prereqs = [];
            const preSet = new Set();
            for (let p = 0; p < required.length; p++) {
              const pid = _checkIdentifier(required[p], "prerequisite ID");
              if (preSet.has(pid)) {
                throw new AuditValidationError(jobId + ": duplicate prerequisite");
              }
              preSet.add(pid);
              prereqs.push(pid);
            }
            deps.set(jobId, prereqs);
          }
        }
        if (windows.size === 0) {
          throw new AuditValidationError(scenarioId + ": no jobs");
        }
        if (deps.size > 0) {
          _checkDependencies(deps, windows);
        }

        const records = new Map();
        for (let i = 0; i < handoffs.length; i++) {
          const rec = handoffs[i];
          const hPath = scPath !== null ? (scPath + "/handoffs/" + i) : null;
          _checkObjectFields(
            rec,
            "handoff at index " + i,
            ["job_id", "completed_minute", "evidence_recorded"],
            ["evidence_minute"]
          );
          const jobId = _checkIdentifier(rec.job_id, "handoff job ID");
          if (!windows.has(jobId) || records.has(jobId)) {
            throw new AuditValidationError("handoff must name one known job exactly once: " + jobId);
          }
          const ts = _checkMinute(
            rec.completed_minute,
            "completed_minute",
            hPath !== null ? (hPath + "/completed_minute") : null,
            floatMarkers
          );
          if (ts < windows.get(jobId)[0]) {
            throw new AuditValidationError(jobId + ": handoff precedes the ready minute");
          }
          let ev = rec.evidence_recorded;
          if (typeof ev !== "boolean") {
            throw new AuditValidationError(jobId + ": evidence_recorded must be a boolean");
          }
          let receipt = null;
          if (_hasOwn(rec, "evidence_minute")) {
            if (!ev) {
              throw new AuditValidationError(jobId + ": evidence_minute requires evidence_recorded to be true");
            }
            receipt = _checkMinute(
              rec.evidence_minute,
              "evidence_minute",
              hPath !== null ? (hPath + "/evidence_minute") : null,
              floatMarkers
            );
            if (receipt < ts) {
              throw new AuditValidationError(jobId + ": evidence_minute precedes completion");
            }
            ev = (checkedAsOf === null) || receipt <= checkedAsOf;
            if (!ev) receipt = null;
          }
          records.set(jobId, [ts, ev, receipt]);
        }

        const visible = new Map();
        for (const entry of records.entries()) {
          if (checkedAsOf === null || entry[1][0] <= checkedAsOf) {
            visible.set(entry[0], entry[1]);
          }
        }

        const counts = { confirmed_on_time: 0, confirmed_late: 0, unconfirmed: 0 };
        if (checkedAsOf === null) {
          counts.no_record = 0;
        } else {
          counts.not_ready = 0;
          counts.pending = 0;
          counts.overdue = 0;
        }

        const results = [];
        for (const entry of windows.entries()) {
          const jobId = entry[0];
          const ready = entry[1][0];
          const due = entry[1][1];
          const rec = visible.get(jobId) || [null, null, null];
          let delay = null;
          let status = "";
          if (rec[0] === null) {
            if (checkedAsOf === null) status = "no_record";
            else if (checkedAsOf < ready) status = "not_ready";
            else if (checkedAsOf <= due) status = "pending";
            else status = "overdue";
          } else {
            delay = Math.max(rec[0] - due, 0);
            status = rec[1] ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed";
          }
          counts[status] += 1;
          const jobResult = {
            job_id: jobId,
            ready_minute: ready,
            due_minute: due,
            completed_minute: rec[0],
            delay_minutes: delay,
            evidence_recorded: rec[1],
            status: status
          };
          if (forUi) {
            jobResult.evidence_minute = rec[2];
            jobResult.depends_on = deps.has(jobId) ? deps.get(jobId).slice() : [];
          } else if (rec[2] !== null) {
            jobResult.evidence_minute = rec[2];
          }
          results.push(jobResult);
        }

        const issues = [];
        const depKeys = Array.from(deps.keys()).sort();
        for (const jobId of depKeys) {
          if (!visible.has(jobId)) continue;
          const completed = visible.get(jobId)[0];
          const prereqs = deps.get(jobId).slice().sort();
          for (const pre of prereqs) {
            let reason = null;
            if (!visible.has(pre)) {
              reason = "missing_prerequisite_handoff";
            } else {
              const prior = visible.get(pre);
              if (prior[0] > completed) {
                reason = "handoff_before_prerequisite";
              } else if (!prior[1]) {
                reason = "unconfirmed_prerequisite";
              }
            }
            if (reason) {
              issues.push({ job_id: jobId, prerequisite_id: pre, reason: reason });
            }
          }
        }

        const report = {
          scenario: scenarioId,
          job_count: results.length,
          summary: counts,
          jobs: results
        };
        if (forUi || deps.size > 0) {
          report.dependency_issues = issues;
        }
        if (checkedAsOf !== null) {
          const flagged = new Set(issues.map(function (i) { return i.job_id; }));
          const queue = results
            .filter(function (j) {
              return j.status === "unconfirmed" || j.status === "overdue" || flagged.has(j.job_id);
            })
            .sort(function (a, b) {
              if (a.due_minute !== b.due_minute) return a.due_minute - b.due_minute;
              return a.job_id < b.job_id ? -1 : (a.job_id > b.job_id ? 1 : 0);
            })
            .map(function (j) { return j.job_id; });
          report.review_queue = queue;
        }
        return report;
      }

      function auditDocument(doc, asOf, floatMarkers) {
        _checkObjectFields(doc, "document", ["schema", "scenarios"], []);
        if (doc.schema !== AUDIT_SCHEMA_ID) {
          throw new AuditValidationError("expected " + AUDIT_SCHEMA_ID);
        }
        const scenarios = _checkArray(doc.scenarios, "scenarios");
        if (scenarios.length === 0) {
          throw new AuditValidationError("expected at least one scenario");
        }
        const effAsOf = asOf === undefined ? null : asOf;
        const audits = [];
        const seenIds = new Set();
        for (let i = 0; i < scenarios.length; i++) {
          const scPath = "/scenarios/" + i;
          const rep = _auditScenarioInternal(scenarios[i], effAsOf, floatMarkers || null, scPath, false);
          if (seenIds.has(rep.scenario)) {
            throw new AuditValidationError("expected unique scenario IDs");
          }
          seenIds.add(rep.scenario);
          audits.push(rep);
        }
        return audits;
      }

      function validateDocument(doc, floatMarkers) {
        auditDocument(doc, null, floatMarkers || null);
        return doc;
      }

      function auditScenario(scenario, asOf) {
        return _auditScenarioInternal(scenario, asOf === undefined ? null : asOf, null, null, true);
      }

      function reviewQueueChanges(earlier, current) {
        const eSet = new Set(earlier);
        const cSet = new Set(current);
        return {
          entered: current.filter(function (id) { return !eSet.has(id); }),
          cleared: earlier.filter(function (id) { return !cSet.has(id); }),
          still_queued: current.filter(function (id) { return eSet.has(id); })
        };
      }

      function analyzeLifecycleScenario(scenario, horizonOpt, floatMarkers, scPath) {
        _auditScenarioInternal(scenario, null, floatMarkers || null, scPath !== undefined ? scPath : null, false);
        const handoffByJob = new Map();
        for (const rec of scenario.handoffs) {
          handoffByJob.set(rec.job_id, rec);
        }
        const jobOrder = [];
        const jobWindows = new Map();
        const directPrereqs = new Map();
        const directDeps = new Map();
        const compByJob = new Map();
        const evLogByJob = new Map();
        const evMinByJob = new Map();
        let steadyState = 0;

        for (const job of scenario.jobs) {
          const jid = job.id;
          jobOrder.push(jid);
          jobWindows.set(jid, [job.ready_minute, job.due_minute]);
          directPrereqs.set(jid, []);
          directDeps.set(jid, []);
          const rec = handoffByJob.get(jid);
          if (rec) {
            compByJob.set(jid, rec.completed_minute);
            evLogByJob.set(jid, rec.evidence_recorded);
            const hasEvMin = _hasOwn(rec, "evidence_minute");
            evMinByJob.set(jid, hasEvMin ? rec.evidence_minute : null);
            const finalEv = hasEvMin ? rec.evidence_minute : rec.completed_minute;
            if (finalEv > steadyState) steadyState = finalEv;
          } else {
            compByJob.set(jid, null);
            evLogByJob.set(jid, null);
            evMinByJob.set(jid, null);
            const bound = job.due_minute < AUDIT_MAX_MINUTE ? (job.due_minute + 1) : job.ready_minute;
            if (bound > steadyState) steadyState = bound;
          }
        }
        for (const job of scenario.jobs) {
          const jid = job.id;
          if (job.depends_on && job.depends_on.length > 0) {
            const prereqs = job.depends_on.slice().sort();
            directPrereqs.set(jid, prereqs);
            for (const p of prereqs) {
              directDeps.get(p).push(jid);
            }
          }
        }

        const horizon = (horizonOpt === null || horizonOpt === undefined)
          ? steadyState
          : _checkMinute(horizonOpt, "horizon", null, null);

        // Pre-index pairwise-disjoint state-change buckets for minutes in (0, horizon] (O(N + E)).
        const pointSet = new Set([0, horizon]);
        const readyAt = new Map();
        const overdueAt = new Map();
        const completeAt = new Map();
        const evidenceAt = new Map();
        function pushBucket(map, minute, jid) {
          let list = map.get(minute);
          if (!list) {
            list = [];
            map.set(minute, list);
          }
          list.push(jid);
        }

        for (const jid of jobOrder) {
          const win = jobWindows.get(jid);
          const ready = win[0];
          const dueAfter = win[1] + 1;
          const comp = compByJob.get(jid);
          if (comp === null) {
            if (ready > 0 && ready <= horizon) {
              pointSet.add(ready);
              pushBucket(readyAt, ready, jid);
            }
            if (dueAfter > 0 && dueAfter <= horizon) {
              pointSet.add(dueAfter);
              pushBucket(overdueAt, dueAfter, jid);
            }
          } else {
            if (ready > 0 && ready < comp && ready <= horizon) {
              pointSet.add(ready);
              pushBucket(readyAt, ready, jid);
            }
            if (dueAfter > 0 && dueAfter < comp && dueAfter <= horizon) {
              pointSet.add(dueAfter);
              pushBucket(overdueAt, dueAfter, jid);
            }
            if (comp >= 0 && comp <= horizon) {
              pointSet.add(comp);
              if (comp > 0) pushBucket(completeAt, comp, jid);
            }
            const evMin = evMinByJob.get(jid);
            if (evMin !== null && evMin > comp && evMin <= horizon) {
              pointSet.add(evMin);
              pushBucket(evidenceAt, evMin, jid);
            }
          }
        }
        const criticalMinutes = Array.from(pointSet).sort(function (a, b) { return a - b; });

        // Incremental audit state & lazy-flush O(N + E) accumulators mirroring queue_lifecycle.py
        const visible = new Map();
        const evVis = new Map();
        const statusByJob = new Map();
        const jobEdgeIssues = new Map();
        const inQueue = new Map();
        const activeQueueSet = new Set();
        const accStart = new Map();
        const acc = new Map();
        const rootMap = new Map();

        for (const jid of jobOrder) {
          jobEdgeIssues.set(jid, new Map());
          accStart.set(jid, 0);
          acc.set(jid, {
            job_id: jid,
            queued_minutes: 0,
            own_cause_queued_minutes: 0,
            cascade_only_queued_minutes: 0,
            dwell_by_reason: {
              overdue: 0,
              unconfirmed: 0,
              missing_prerequisite_handoff: 0,
              handoff_before_prerequisite: 0,
              unconfirmed_prerequisite: 0
            },
            status_at_horizon: "not_ready",
            remains_queued_at_horizon: false,
            has_irreversible_order_violation: false
          });
          rootMap.set(jid, {
            prerequisite_id: jid,
            downstream_edge_issue_minutes: 0,
            downstream_cascade_only_edge_minutes: 0,
            affected: new Set(),
            reasons: new Set()
          });

          const win = jobWindows.get(jid);
          const comp = compByJob.get(jid);
          if (comp !== null && comp <= 0) {
            visible.set(jid, true);
            const evMin = evMinByJob.get(jid);
            const evV = evMin !== null ? (evMin <= 0) : Boolean(evLogByJob.get(jid));
            evVis.set(jid, evV);
            const delay = Math.max(comp - win[1], 0);
            statusByJob.set(jid, evV ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed");
          } else {
            visible.set(jid, false);
            evVis.set(jid, null);
            statusByJob.set(jid, 0 < win[0] ? "not_ready" : "pending");
          }
        }

        function edgeReason(jid, prereqId) {
          if (!visible.get(jid)) return null;
          if (!visible.get(prereqId)) return "missing_prerequisite_handoff";
          const cPre = compByJob.get(prereqId);
          const cJob = compByJob.get(jid);
          if (cPre > cJob) return "handoff_before_prerequisite";
          if (!evVis.get(prereqId)) return "unconfirmed_prerequisite";
          return null;
        }

        for (const jid of jobOrder) {
          if (visible.get(jid)) {
            const emap = jobEdgeIssues.get(jid);
            for (const pre of directPrereqs.get(jid)) {
              const r = edgeReason(jid, pre);
              if (r !== null) emap.set(pre, r);
            }
          }
        }

        for (const jid of jobOrder) {
          const st = statusByJob.get(jid);
          const q0 = st === "overdue" || st === "unconfirmed" || jobEdgeIssues.get(jid).size > 0;
          inQueue.set(jid, q0);
          if (q0) activeQueueSet.add(jid);
        }

        let totalOwnCause = 0;
        let totalCascadeOnly = 0;

        function flushJob(jid, upToExclusive) {
          const start = accStart.get(jid);
          const weight = upToExclusive - start;
          if (weight <= 0) return;
          if (inQueue.get(jid)) {
            const entry = acc.get(jid);
            entry.queued_minutes += weight;
            const st = statusByJob.get(jid);
            const hasOwn = st === "overdue" || st === "unconfirmed";
            if (hasOwn) {
              entry.own_cause_queued_minutes += weight;
              totalOwnCause += weight;
              entry.dwell_by_reason[st] += weight;
            } else {
              entry.cascade_only_queued_minutes += weight;
              totalCascadeOnly += weight;
            }
            const emap = jobEdgeIssues.get(jid);
            if (emap.size > 0) {
              const seenReasons = new Set();
              for (const pair of emap.entries()) {
                const pre = pair[0];
                const reason = pair[1];
                if (!seenReasons.has(reason)) {
                  seenReasons.add(reason);
                  entry.dwell_by_reason[reason] += weight;
                }
                const rEntry = rootMap.get(pre);
                rEntry.downstream_edge_issue_minutes += weight;
                if (!hasOwn) rEntry.downstream_cascade_only_edge_minutes += weight;
                rEntry.affected.add(jid);
                rEntry.reasons.add(reason);
              }
            }
          }
          accStart.set(jid, upToExclusive);
        }

        const timeline = [];
        const depth0 = activeQueueSet.size;
        let maxQueueDepth = depth0;
        const seg0End = criticalMinutes.length > 1 ? (criticalMinutes[1] - 1) : horizon;
        const weight0 = seg0End + 1;
        let totalQueueJobMinutes = depth0 * weight0;
        timeline.push({
          start_minute: 0,
          end_minute: seg0End,
          duration_minutes: weight0,
          depth: depth0
        });

        for (let idx = 1; idx < criticalMinutes.length; idx++) {
          const t = criticalMinutes[idx];
          const segEnd = idx + 1 < criticalMinutes.length ? (criticalMinutes[idx + 1] - 1) : horizon;
          const weight = segEnd - t + 1;

          const rJobs = readyAt.get(t) || [];
          const oJobs = overdueAt.get(t) || [];
          const cJobs = completeAt.get(t) || [];
          const eJobs = evidenceAt.get(t) || [];

          const touchedJobs = new Set();
          for (const jid of rJobs) touchedJobs.add(jid);
          for (const jid of oJobs) touchedJobs.add(jid);
          for (const jid of cJobs) touchedJobs.add(jid);
          for (const jid of eJobs) touchedJobs.add(jid);
          for (const p of cJobs) {
            for (const dep of directDeps.get(p)) {
              if (visible.get(dep)) touchedJobs.add(dep);
            }
          }
          for (const p of eJobs) {
            for (const dep of directDeps.get(p)) {
              if (visible.get(dep)) touchedJobs.add(dep);
            }
          }

          for (const jid of touchedJobs) flushJob(jid, t);

          for (const jid of rJobs) statusByJob.set(jid, "pending");
          for (const jid of oJobs) statusByJob.set(jid, "overdue");
          for (const jid of cJobs) {
            visible.set(jid, true);
            const evMin = evMinByJob.get(jid);
            const evV = evMin !== null ? (evMin <= t) : Boolean(evLogByJob.get(jid));
            evVis.set(jid, evV);
            const delay = Math.max(t - jobWindows.get(jid)[1], 0);
            statusByJob.set(jid, evV ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed");
          }
          for (const jid of eJobs) {
            evVis.set(jid, true);
            const delay = Math.max(compByJob.get(jid) - jobWindows.get(jid)[1], 0);
            statusByJob.set(jid, delay ? "confirmed_late" : "confirmed_on_time");
          }

          for (const jid of cJobs) {
            const emap = jobEdgeIssues.get(jid);
            for (const pre of directPrereqs.get(jid)) {
              const nr = edgeReason(jid, pre);
              if (nr === null) emap.delete(pre);
              else emap.set(pre, nr);
            }
          }
          for (const p of cJobs) {
            for (const dep of directDeps.get(p)) {
              if (!visible.get(dep)) continue;
              const emap = jobEdgeIssues.get(dep);
              const nr = edgeReason(dep, p);
              if (nr === null) emap.delete(p);
              else emap.set(p, nr);
            }
          }
          for (const p of eJobs) {
            for (const dep of directDeps.get(p)) {
              if (!visible.get(dep)) continue;
              const emap = jobEdgeIssues.get(dep);
              const nr = edgeReason(dep, p);
              if (nr === null) emap.delete(p);
              else emap.set(p, nr);
            }
          }

          for (const jid of touchedJobs) {
            const st = statusByJob.get(jid);
            const nowQ = st === "overdue" || st === "unconfirmed" || jobEdgeIssues.get(jid).size > 0;
            if (nowQ && !inQueue.get(jid)) activeQueueSet.add(jid);
            else if (!nowQ && inQueue.get(jid)) activeQueueSet.delete(jid);
            inQueue.set(jid, nowQ);
          }

          const depthNow = activeQueueSet.size;
          if (depthNow > maxQueueDepth) maxQueueDepth = depthNow;
          totalQueueJobMinutes += depthNow * weight;
          timeline.push({
            start_minute: t,
            end_minute: segEnd,
            duration_minutes: weight,
            depth: depthNow
          });
        }

        for (const jid of jobOrder) flushJob(jid, horizon + 1);

        const jobsDwell = [];
        for (const jid of jobOrder) {
          const entry = acc.get(jid);
          entry.status_at_horizon = statusByJob.get(jid) || "not_ready";
          entry.remains_queued_at_horizon = activeQueueSet.has(jid);
          entry.has_irreversible_order_violation = entry.dwell_by_reason.handoff_before_prerequisite > 0;
          jobsDwell.push(entry);
        }

        const rootCauses = [];
        for (const rEntry of rootMap.values()) {
          if (rEntry.downstream_edge_issue_minutes > 0) {
            rootCauses.push({
              prerequisite_id: rEntry.prerequisite_id,
              downstream_edge_issue_minutes: rEntry.downstream_edge_issue_minutes,
              downstream_cascade_only_edge_minutes: rEntry.downstream_cascade_only_edge_minutes,
              affected_downstream_jobs: Array.from(rEntry.affected).sort(),
              reasons_caused: Array.from(rEntry.reasons).sort()
            });
          }
        }
        rootCauses.sort(function (a, b) {
          if (a.downstream_edge_issue_minutes !== b.downstream_edge_issue_minutes) {
            return b.downstream_edge_issue_minutes - a.downstream_edge_issue_minutes;
          }
          return a.prerequisite_id < b.prerequisite_id ? -1 : (a.prerequisite_id > b.prerequisite_id ? 1 : 0);
        });

        return {
          scenario: scenario.id,
          steady_state_minute: steadyState,
          max_queue_depth: maxQueueDepth,
          critical_minutes: criticalMinutes,
          timeline: timeline,
          jobs_dwell: jobsDwell,
          total_queue_job_minutes: totalQueueJobMinutes,
          total_own_cause_queue_minutes: totalOwnCause,
          total_cascade_only_queue_minutes: totalCascadeOnly,
          root_cause_prerequisites: rootCauses
        };
      }

      // Pure mirror of staffing_envelope._build_cell_record's SLA predicate (Section 11).
      function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait) {
        if (slaMaxWait === null || slaMaxWait === undefined) return null;
        if (!Number.isSafeInteger(slaMaxWait) || slaMaxWait < 0) return false;
        if (!Number.isSafeInteger(untriaged) || untriaged !== 0) return false;
        if (!Number.isSafeInteger(maxWait) || maxWait < 0) return false;
        return maxWait <= slaMaxWait;
      }

      // Pure lossless unpacker for packed embedded Explorer DATA payload.
      function unpackExplorerData(data) {
        const bad = new Set(["__proto__", "constructor", "prototype"]);
        const fail = m => { throw new Error("explorer unpack: " + m); };
        const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
        function clone(v) {
          if (Array.isArray(v)) return v.map(clone);
          if (!isObj(v)) return v;
          const o = {};
          for (const k of Object.keys(v)) {
            if (bad.has(k)) fail("forbidden key " + k);
            o[k] = clone(v[k]);
          }
          return o;
        }
        function checkCols(cols, lbl) {
          if (!Array.isArray(cols)) fail("cols " + lbl);
          const seen = new Set();
          for (const c of cols) {
            if (typeof c !== "string" || !c || bad.has(c) || seen.has(c)) fail("col " + lbl);
            seen.add(c);
          }
          return cols;
        }
        function expandObj(cols, r, lbl) {
          if (!Array.isArray(r) || r.length !== cols.length) fail("row len " + lbl);
          const o = {};
          for (let i = 0; i < cols.length; i++) o[cols[i]] = r[i];
          return o;
        }
        function expandRows(cols, rows, lbl) {
          if (!Array.isArray(rows)) fail("rows " + lbl);
          return rows.map(r => expandObj(cols, r, lbl));
        }
        function expandTbl(tbl, lbl) {
          if (Array.isArray(tbl)) return tbl;
          if (!isObj(tbl)) fail("table " + lbl);
          const ks = Object.keys(tbl);
          if (ks.length !== 2 || !_hasOwn(tbl, "cols") || !_hasOwn(tbl, "rows")) fail("shape " + lbl);
          return expandRows(checkCols(tbl.cols, lbl), tbl.rows, lbl);
        }
        if (!isObj(data)) fail("root must be object");
        const out = clone(data);
        if (_hasOwn(out, "review_triage") && isObj(out.review_triage)) {
          const rt = out.review_triage;
          const hasTs = _hasOwn(rt, "triage_schedule_columns"), hasSr = _hasOwn(rt, "shift_report_columns");
          const hasPc = _hasOwn(rt, "policy_comparison_columns"), hasSum = _hasOwn(rt, "summary_columns"), hasInv = _hasOwn(rt, "invariants_columns");
          if (hasTs !== hasSr || ((hasPc || hasSum || hasInv) && !hasTs)) fail("rt cols");
          const tsCols = hasTs ? checkCols(rt.triage_schedule_columns, "rt.ts") : null;
          const srCols = hasSr ? checkCols(rt.shift_report_columns, "rt.sr") : null;
          const pcCols = hasPc ? checkCols(rt.policy_comparison_columns, "rt.pc") : null;
          const sumCols = hasSum ? checkCols(rt.summary_columns, "rt.sum") : null;
          const invCols = hasInv ? checkCols(rt.invariants_columns, "rt.inv") : null;
          if (hasTs) { delete rt.triage_schedule_columns; delete rt.shift_report_columns; }
          if (hasPc) delete rt.policy_comparison_columns;
          if (hasSum) delete rt.summary_columns;
          if (hasInv) delete rt.invariants_columns;
          if (_hasOwn(rt, "cases")) {
            if (!Array.isArray(rt.cases)) fail("rt.cases");
            for (const c of rt.cases) {
              if (!isObj(c) || !_hasOwn(c, "by_policy") || !isObj(c.by_policy)) fail("rt.case");
              if (hasPc) {
                if (!_hasOwn(c, "policy_comparison") || !isObj(c.policy_comparison)) fail("rt.pc");
                const pc = c.policy_comparison;
                for (const pk of Object.keys(pc)) pc[pk] = expandObj(pcCols, pc[pk], "rt.pc." + pk);
              }
              const bp = c.by_policy, pKeys = Object.keys(bp);
              for (const pk of pKeys) {
                const pv = bp[pk];
                if (typeof pv === "string") continue;
                if (!isObj(pv)) fail("rt.pol " + pk);
                if (hasTs) {
                  if (!_hasOwn(pv, "triage_schedule") || !_hasOwn(pv, "shift_reports")) fail("rt.tbl " + pk);
                  pv.triage_schedule = expandRows(tsCols, pv.triage_schedule, "rt.ts");
                  pv.shift_reports = expandRows(srCols, pv.shift_reports, "rt.sr");
                }
                if (hasSum) {
                  if (!_hasOwn(pv, "summary")) fail("rt.sum " + pk);
                  pv.summary = expandObj(sumCols, pv.summary, "rt.sum");
                }
                if (hasInv) {
                  if (!_hasOwn(pv, "invariants")) fail("rt.inv " + pk);
                  pv.invariants = expandObj(invCols, pv.invariants, "rt.inv");
                }
              }
              for (const pk of pKeys) {
                if (typeof bp[pk] !== "string") continue;
                let tgt = bp[pk];
                const seen = new Set([pk]);
                while (typeof tgt === "string") {
                  if (bad.has(tgt) || !_hasOwn(bp, tgt)) fail("missing alias " + tgt);
                  if (seen.has(tgt)) fail("cyclic alias " + tgt);
                  seen.add(tgt);
                  const tv = bp[tgt];
                  if (typeof tv === "string") tgt = tv;
                  else if (isObj(tv)) { bp[pk] = clone(tv); tgt = null; }
                  else fail("bad alias " + tgt);
                }
              }
            }
          }
        }
        if (_hasOwn(out, "queue_lifecycle") && isObj(out.queue_lifecycle)) {
          const ql = out.queue_lifecycle;
          const hJ = _hasOwn(ql, "job_lifecycle_columns"), hD = _hasOwn(ql, "depth_step_columns"), hS = _hasOwn(ql, "sweep_row_columns"), hSum = _hasOwn(ql, "scenario_summary_columns");
          if (hJ || hD || hS || hSum) {
            if (!(hJ && hD && hS)) fail("ql cols");
            const jCols = checkCols(ql.job_lifecycle_columns, "ql.jl"), dCols = checkCols(ql.depth_step_columns, "ql.ds"), sCols = checkCols(ql.sweep_row_columns, "ql.sw"), sumCols = hSum ? checkCols(ql.scenario_summary_columns, "ql.sum") : null;
            delete ql.job_lifecycle_columns; delete ql.depth_step_columns; delete ql.sweep_row_columns;
            if (hSum) delete ql.scenario_summary_columns;
            if (_hasOwn(ql, "fixtures")) {
              if (!Array.isArray(ql.fixtures)) fail("ql.fixtures");
              for (const fx of ql.fixtures) {
                if (!isObj(fx) || !_hasOwn(fx, "scenarios") || !Array.isArray(fx.scenarios) || !_hasOwn(fx, "sweeps") || !isObj(fx.sweeps)) fail("ql.fx");
                for (const sc of fx.scenarios) {
                  if (!isObj(sc) || !_hasOwn(sc, "job_lifecycles") || !_hasOwn(sc, "depth_steps")) fail("ql.sc");
                  sc.job_lifecycles = expandRows(jCols, sc.job_lifecycles, "ql.jl");
                  sc.depth_steps = expandRows(dCols, sc.depth_steps, "ql.ds");
                  if (hSum) {
                    if (!_hasOwn(sc, "summary")) fail("ql.sum");
                    sc.summary = expandObj(sumCols, sc.summary, "ql.sum");
                  }
                }
                for (const sk of Object.keys(fx.sweeps)) {
                  const sw = fx.sweeps[sk];
                  if (!isObj(sw) || !_hasOwn(sw, "rows")) fail("ql.sw " + sk);
                  sw.rows = expandRows(sCols, sw.rows, "ql.sw." + sk);
                }
              }
            }
          }
        }
        for (const pair of __COL_PACK_SPECS_JSON__) {
          if (_hasOwn(out, pair[0]) && isObj(out[pair[0]])) {
            const sec = out[pair[0]];
            for (const tk of pair[1]) {
              const parts = tk.split(".");
              let cur = sec;
              for (let pi = 0; pi < parts.length - 1; pi++) {
                cur = (isObj(cur) && _hasOwn(cur, parts[pi])) ? cur[parts[pi]] : null;
              }
              const leaf = parts[parts.length - 1];
              if (isObj(cur) && _hasOwn(cur, leaf)) cur[leaf] = expandTbl(cur[leaf], pair[0] + "." + tk);
            }
          }
        }
        return out;
      }"""



def compact_base_engine_js(code: str) -> str:
    """Compact base audit engine JS while preserving BEGIN_AUDIT_ENGINE & staffingSlaSatisfied signature."""
    marker = "function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait)"
    out = explorer_compaction.compact_js(code)
    out = out.replace("function staffingSlaSatisfied(untriaged,maxWait,slaMaxWait)", marker)
    return "      // BEGIN_AUDIT_ENGINE\n" + out
