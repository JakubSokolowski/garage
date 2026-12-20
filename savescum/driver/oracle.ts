/**
 * Pure deterministic simulation oracle for Garage v2 (3-node CRDT + Dynamo quorum S3 object store).
 *
 * Strictly zero network, filesystem, or Savescum SDK dependencies (Rule 4 of `docs/driver-oracles.md`)
 * so every invariant, ambiguity transition, keep-alive DELETE 404 classifier, and postponement branch
 * can be unit-tested deterministically via `bun test oracle.test.ts`.
 */
import { createHash } from "node:crypto";

export type WriteKind = "put" | "multipart";

export interface PayloadSpec {
  readonly key: string;
  readonly version: number;
  readonly kind: WriteKind;
  readonly bodySize: number;
  readonly totalSize: number;
  readonly bodySha256: string;
  readonly fullSha256: string;
  readonly bytes: Uint8Array;
}

export interface ObjectVersionRecord {
  readonly key: string;
  readonly version: number;
  readonly kind: WriteKind;
  readonly totalSize: number;
  readonly bodySha256: string;
  readonly fullSha256: string;
  readonly etag?: string;
}

export type PayloadVerifyResult =
  | {
      readonly ok: true;
      readonly key: string;
      readonly version: number;
      readonly kind: WriteKind;
      readonly bodySize: number;
      readonly totalSize: number;
      readonly bodySha256: string;
      readonly fullSha256: string;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail: string;
    };

export interface UploadedPartRecord {
  readonly partNumber: number;
  readonly etag: string;
  readonly size: number;
}

export type OpenUploadStatus =
  | "uploading"
  | "completed"
  | "aborted"
  | "ambiguous_complete"
  | "ambiguous_abort";

export interface OpenMultipartUpload {
  readonly uploadId: string;
  readonly key: string;
  readonly version: number;
  readonly expected: ObjectVersionRecord;
  readonly plannedParts: readonly Uint8Array[];
  readonly uploadedParts: Map<number, UploadedPartRecord>;
  status: OpenUploadStatus;
}

export type GetOutcome =
  | { readonly kind: "ok"; readonly bytes: Uint8Array; readonly etag?: string }
  | { readonly kind: "not_found" }
  | { readonly kind: "http_error"; readonly httpStatus: number; readonly errorCode?: string }
  | { readonly kind: "unreachable"; readonly reason: string };

export type HeadOutcome =
  | { readonly kind: "ok"; readonly contentLength?: number; readonly etag?: string }
  | { readonly kind: "not_found" }
  | { readonly kind: "http_error"; readonly httpStatus: number; readonly errorCode?: string }
  | { readonly kind: "unreachable"; readonly reason: string };

export interface ListedEntry {
  readonly key: string;
  readonly size: number;
  readonly etag: string;
}

export type ListOutcome =
  | { readonly kind: "ok"; readonly items: readonly ListedEntry[] }
  | { readonly kind: "http_error"; readonly httpStatus: number; readonly errorCode?: string }
  | { readonly kind: "unreachable"; readonly reason: string };

export type DeleteLogVerdict = "deleted" | "not_deleted" | "unknown";
export type Delete404Classification = "reconciled_deleted" | "ambiguous" | "possible_loss";

export type OracleVerdict =
  | { readonly status: "ok"; readonly resolved?: string }
  | { readonly status: "postponed"; readonly reason: string }
  | {
      readonly status: "violation";
      readonly id: string;
      readonly signature: string;
      readonly detail: Record<string, unknown>;
    };

export interface NodeObjectDigest {
  readonly key: string;
  readonly size: number;
  readonly etag: string;
  readonly fullSha256: string;
  readonly version: number;
}

export interface NodeQuiescentSnapshot {
  readonly node: string;
  readonly objects: Readonly<Record<string, NodeObjectDigest>>;
}

interface KeyModel {
  confirmed: ObjectVersionRecord | null;
  confirmedDeleted: boolean;
  minConfirmedVersion: number;
  ambiguousWrites: Map<number, ObjectVersionRecord>;
  ambiguousDelete: boolean;
  /**
   * True when an ambiguous delete occurred and a later write was confirmed before the cluster
   * healed; cleared by `onClusterHealed()` once delayed in-flight requests have drained.
   */
  staleDeleteInFlight: boolean;
  /**
   * True when an ambiguous write occurred and a later delete was confirmed before the cluster
   * healed; cleared by `onClusterHealed()` once delayed in-flight requests have drained.
   */
  staleWriteInFlight: boolean;
  abortedVersions: Set<number>;
  activeUploadVersions: Set<number>;
}

const PAYLOAD_MAGIC = "SVSC|v1|";

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Generates a deterministic self-verifying byte payload tagged with key, version, kind,
 * exact body byte length, and SHA-256 checksum.
 */
export function buildObjectPayload(
  key: string,
  version: number,
  kind: WriteKind,
  bodySize: number
): PayloadSpec {
  const safeBodySize = Math.max(1, Math.trunc(bodySize));
  const body = new Uint8Array(safeBodySize);
  let offset = 0;
  let blockIndex = 0;
  while (offset < safeBodySize) {
    const digest = createHash("sha256")
      .update(`${key}:${version}:${kind}:${blockIndex}`, "utf8")
      .digest();
    const take = Math.min(digest.length, safeBodySize - offset);
    body.set(digest.subarray(0, take), offset);
    offset += take;
    blockIndex += 1;
  }

  const bodySha256 = sha256Hex(body);
  const headerText = `${PAYLOAD_MAGIC}${key}|${version}|${kind}|${safeBodySize}|${bodySha256}\n`;
  const headerBytes = Buffer.from(headerText, "utf8");
  const full = new Uint8Array(headerBytes.byteLength + body.byteLength);
  full.set(headerBytes, 0);
  full.set(body, headerBytes.byteLength);

  return {
    key,
    version,
    kind,
    bodySize: safeBodySize,
    totalSize: full.byteLength,
    bodySha256,
    fullSha256: sha256Hex(full),
    bytes: full,
  };
}

export function payloadToRecord(spec: PayloadSpec, etag?: string): ObjectVersionRecord {
  return {
    key: spec.key,
    version: spec.version,
    kind: spec.kind,
    totalSize: spec.totalSize,
    bodySha256: spec.bodySha256,
    fullSha256: spec.fullSha256,
    ...(etag !== undefined ? { etag } : {}),
  };
}

/** Splits `bytes` into `partCount` non-empty slices whose concatenation equals `bytes`. */
export function splitPayloadIntoParts(bytes: Uint8Array, partCount: number): Uint8Array[] {
  const clamped = Math.max(1, Math.min(Math.trunc(partCount), bytes.byteLength));
  const parts: Uint8Array[] = [];
  const baseSize = Math.floor(bytes.byteLength / clamped);
  let offset = 0;
  for (let i = 0; i < clamped; i += 1) {
    const end = i === clamped - 1 ? bytes.byteLength : offset + baseSize;
    parts.push(bytes.subarray(offset, end));
    offset = end;
  }
  return parts;
}

/** Verifies the framing, key tag, exact length, and SHA-256 integrity of a downloaded object. */
export function verifyObjectPayload(expectedKey: string, bytes: Uint8Array): PayloadVerifyResult {
  const nlIndex = bytes.indexOf(0x0a);
  if (nlIndex <= 0 || nlIndex > 512) {
    return {
      ok: false,
      reason: "corrupt_header",
      detail: `missing or malformed payload header newline (totalBytes=${bytes.byteLength})`,
    };
  }
  const headerStr = Buffer.from(bytes.subarray(0, nlIndex)).toString("utf8");
  if (!headerStr.startsWith(PAYLOAD_MAGIC)) {
    return {
      ok: false,
      reason: "bad_magic",
      detail: `payload header missing ${PAYLOAD_MAGIC} prefix: ${headerStr.slice(0, 64)}`,
    };
  }
  const fields = headerStr.slice(PAYLOAD_MAGIC.length).split("|");
  if (fields.length !== 5) {
    return {
      ok: false,
      reason: "bad_header_fields",
      detail: `expected 5 header fields, got ${fields.length}`,
    };
  }
  const [key, versionStr, kind, bodySizeStr, expectedBodySha] = fields as [
    string,
    string,
    string,
    string,
    string,
  ];
  if (key !== expectedKey) {
    return {
      ok: false,
      reason: "key_mismatch",
      detail: `expected key=${expectedKey}, payload tagged with key=${key}`,
    };
  }
  if (kind !== "put" && kind !== "multipart") {
    return {
      ok: false,
      reason: "invalid_kind",
      detail: `unexpected write kind=${kind}`,
    };
  }
  const version = Number.parseInt(versionStr, 10);
  const bodySize = Number.parseInt(bodySizeStr, 10);
  if (!Number.isInteger(version) || version <= 0 || !Number.isInteger(bodySize) || bodySize <= 0) {
    return {
      ok: false,
      reason: "invalid_numeric_header",
      detail: `invalid version=${versionStr} or bodySize=${bodySizeStr}`,
    };
  }
  const body = bytes.subarray(nlIndex + 1);
  if (body.byteLength !== bodySize) {
    return {
      ok: false,
      reason: "length_mismatch",
      detail: `header declared bodySize=${bodySize}, received ${body.byteLength} bytes`,
    };
  }
  const actualBodySha = sha256Hex(body);
  if (actualBodySha !== expectedBodySha) {
    return {
      ok: false,
      reason: "checksum_mismatch",
      detail: `body sha256 mismatch: expected=${expectedBodySha} actual=${actualBodySha}`,
    };
  }
  return {
    ok: true,
    key,
    version,
    kind,
    bodySize,
    totalSize: bytes.byteLength,
    bodySha256: actualBodySha,
    fullSha256: sha256Hex(bytes),
  };
}

export function isTransientHttpFailure(httpStatus: number, errorCode?: string): boolean {
  if (httpStatus >= 500 || httpStatus === 408 || httpStatus === 429) {
    return true;
  }
  if (
    errorCode === "RequestTimeTooSkewed" ||
    errorCode === "SlowDown" ||
    errorCode === "ServiceUnavailable" ||
    errorCode === "InternalError"
  ) {
    return true;
  }
  return false;
}

export class GarageOracle {
  private readonly keys = new Map<string, KeyModel>();
  private readonly uploads = new Map<string, OpenMultipartUpload>();
  private versionCounter = 0;

  private ensureKey(key: string): KeyModel {
    let model = this.keys.get(key);
    if (!model) {
      model = {
        confirmed: null,
        confirmedDeleted: false,
        minConfirmedVersion: 0,
        ambiguousWrites: new Map(),
        ambiguousDelete: false,
        staleDeleteInFlight: false,
        staleWriteInFlight: false,
        abortedVersions: new Set(),
        activeUploadVersions: new Set(),
      };
      this.keys.set(key, model);
    }
    return model;
  }

  nextVersion(): number {
    this.versionCounter += 1;
    return this.versionCounter;
  }

  hasOpenUploadForKey(key: string): boolean {
    for (const u of this.uploads.values()) {
      if (u.key === key && u.status === "uploading") {
        return true;
      }
    }
    return false;
  }

  getOpenUploads(): readonly OpenMultipartUpload[] {
    return Array.from(this.uploads.values()).filter((u) => u.status === "uploading");
  }

  getUpload(uploadId: string): OpenMultipartUpload | undefined {
    return this.uploads.get(uploadId);
  }

  trackedKeys(): string[] {
    return Array.from(this.keys.keys()).sort();
  }

  confirmedActiveKeys(): string[] {
    const out: string[] = [];
    for (const [key, model] of this.keys) {
      if (model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
        out.push(key);
      }
    }
    return out.sort();
  }

  confirmedDeletedKeys(): string[] {
    const out: string[] = [];
    for (const [key, model] of this.keys) {
      if (
        model.confirmedDeleted &&
        model.ambiguousWrites.size === 0 &&
        !model.staleWriteInFlight
      ) {
        out.push(key);
      }
    }
    return out.sort();
  }

  hasPendingDelete(key: string): boolean {
    const m = this.keys.get(key);
    return Boolean(m && (m.ambiguousDelete || m.staleDeleteInFlight));
  }

  hasAmbiguousWrite(key: string): boolean {
    const m = this.keys.get(key);
    return Boolean(m && (m.ambiguousWrites.size > 0 || m.staleWriteInFlight));
  }

  /** Records a confirmed `200 OK` PutObject or CompleteMultipartUpload. */
  recordPutConfirmed(record: ObjectVersionRecord): void {
    const model = this.ensureKey(record.key);
    if (model.ambiguousDelete) {
      // A prior timed-out DELETE might still be in flight on a partitioned/delayed node until heal.
      model.staleDeleteInFlight = true;
    }
    model.confirmed = record;
    model.confirmedDeleted = false;
    model.ambiguousDelete = false;
    model.minConfirmedVersion = Math.max(model.minConfirmedVersion, record.version);
    model.ambiguousWrites.delete(record.version);
    // Drop any older ambiguous writes strictly superseded by this confirmed write.
    for (const ver of model.ambiguousWrites.keys()) {
      if (ver < record.version) {
        model.ambiguousWrites.delete(ver);
      }
    }
    model.abortedVersions.delete(record.version);
    model.activeUploadVersions.delete(record.version);
  }

  /** Records an ambiguous (timeout/reset/5xx) PutObject or CompleteMultipartUpload per Rule 1. */
  recordPutAmbiguous(record: ObjectVersionRecord): void {
    const model = this.ensureKey(record.key);
    model.ambiguousWrites.set(record.version, record);
    model.activeUploadVersions.delete(record.version);
  }

  /** Records a confirmed `204 No Content` DeleteObject. */
  recordDeleteConfirmed(key: string): void {
    const model = this.ensureKey(key);
    if (model.ambiguousWrites.size > 0) {
      // A prior timed-out write could still land on a delayed node until heal.
      model.staleWriteInFlight = true;
    }
    model.confirmed = null;
    model.confirmedDeleted = true;
    model.ambiguousDelete = false;
    model.staleDeleteInFlight = false;
  }

  /** Records an ambiguous (timeout/reset/5xx) DeleteObject per Rule 1. */
  recordDeleteAmbiguous(key: string): void {
    const model = this.ensureKey(key);
    if (!model.confirmedDeleted || model.ambiguousWrites.size > 0) {
      model.ambiguousDelete = true;
    }
  }

  /**
   * Rule 5: Classifies an unexpected HTTP `404` returned by an idempotent `DELETE` request
   * against a committed change-log verdict (for example keep-alive retry after `tcp_rst`).
   */
  classifyDelete404(key: string, logVerdict: DeleteLogVerdict): Delete404Classification {
    const model = this.ensureKey(key);
    if (model.confirmedDeleted && model.ambiguousWrites.size === 0) {
      return "reconciled_deleted";
    }
    if (logVerdict === "deleted") {
      this.recordDeleteConfirmed(key);
      return "reconciled_deleted";
    }
    if (logVerdict === "unknown") {
      this.recordDeleteAmbiguous(key);
      return "ambiguous";
    }
    // logVerdict === "not_deleted"
    if (model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
      return "possible_loss";
    }
    return "ambiguous";
  }

  recordMultipartCreated(
    uploadId: string,
    expected: ObjectVersionRecord,
    plannedParts: readonly Uint8Array[]
  ): OpenMultipartUpload {
    const model = this.ensureKey(expected.key);
    model.activeUploadVersions.add(expected.version);
    const upload: OpenMultipartUpload = {
      uploadId,
      key: expected.key,
      version: expected.version,
      expected,
      plannedParts,
      uploadedParts: new Map(),
      status: "uploading",
    };
    this.uploads.set(uploadId, upload);
    return upload;
  }

  recordMultipartPartUploaded(
    uploadId: string,
    partNumber: number,
    etag: string,
    size: number
  ): void {
    const upload = this.uploads.get(uploadId);
    if (!upload || upload.status !== "uploading") {
      return;
    }
    upload.uploadedParts.set(partNumber, { partNumber, etag, size });
  }

  recordMultipartCompleteConfirmed(uploadId: string, etag?: string): void {
    const upload = this.uploads.get(uploadId);
    if (!upload) return;
    upload.status = "completed";
    this.recordPutConfirmed({
      ...upload.expected,
      ...(etag !== undefined ? { etag } : {}),
    });
  }

  recordMultipartCompleteAmbiguous(uploadId: string): void {
    const upload = this.uploads.get(uploadId);
    if (!upload) return;
    upload.status = "ambiguous_complete";
    this.recordPutAmbiguous(upload.expected);
  }

  recordMultipartCompleteRejected(uploadId: string): void {
    const upload = this.uploads.get(uploadId);
    if (!upload) return;
    upload.status = "aborted";
    const model = this.ensureKey(upload.key);
    model.activeUploadVersions.delete(upload.version);
    model.abortedVersions.add(upload.version);
  }

  recordMultipartAbortConfirmed(uploadId: string): void {
    const upload = this.uploads.get(uploadId);
    if (!upload) return;
    upload.status = "aborted";
    const model = this.ensureKey(upload.key);
    model.activeUploadVersions.delete(upload.version);
    model.abortedVersions.add(upload.version);
  }

  recordMultipartAbortAmbiguous(uploadId: string): void {
    const upload = this.uploads.get(uploadId);
    if (!upload) return;
    upload.status = "ambiguous_abort";
    // Because CompleteMultipartUpload was never called, this version must NEVER become visible.
    const model = this.ensureKey(upload.key);
    model.activeUploadVersions.delete(upload.version);
    model.abortedVersions.add(upload.version);
  }

  /**
   * Called after faults are healed and the cluster has settled (all in-flight timed-out
   * RPCs have drained). Clears stale in-flight race flags.
   */
  onClusterHealed(): void {
    for (const model of this.keys.values()) {
      model.staleDeleteInFlight = false;
      model.staleWriteInFlight = false;
    }
  }

  verifyGetResult(
    node: string,
    key: string,
    outcome: GetOutcome,
    options: { quiescent?: boolean } = {}
  ): OracleVerdict {
    if (outcome.kind === "unreachable") {
      return { status: "postponed", reason: `node=${node} unreachable: ${outcome.reason}` };
    }
    if (outcome.kind === "http_error") {
      if (isTransientHttpFailure(outcome.httpStatus, outcome.errorCode)) {
        return {
          status: "postponed",
          reason: `node=${node} transient http=${outcome.httpStatus} code=${outcome.errorCode ?? "none"}`,
        };
      }
      return {
        status: "postponed",
        reason: `node=${node} non-object http=${outcome.httpStatus} code=${outcome.errorCode ?? "none"}`,
      };
    }

    const model = this.keys.get(key);

    if (outcome.kind === "not_found") {
      if (!model) {
        return { status: "ok" };
      }
      if (model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
        return {
          status: "violation",
          id: "read_after_write_durability",
          signature: "lost_acknowledged_object",
          detail: {
            node,
            key,
            expectedVersion: model.confirmed.version,
            expectedKind: model.confirmed.kind,
            expectedSha256: model.confirmed.fullSha256,
            observed: "404 NoSuchKey",
          },
        };
      }
      if (options.quiescent && (model.ambiguousDelete || model.staleDeleteInFlight)) {
        // Quiescent read resolved the ambiguous delete as committed.
        model.confirmed = null;
        model.confirmedDeleted = true;
        model.ambiguousDelete = false;
        model.staleDeleteInFlight = false;
        model.ambiguousWrites.clear();
        return { status: "ok", resolved: "resolved_ambiguous_delete_as_deleted" };
      }
      if (options.quiescent && model.ambiguousWrites.size > 0 && model.confirmed === null) {
        // Quiescent read resolved ambiguous writes on an absent key as rolled back.
        model.ambiguousWrites.clear();
        return { status: "ok", resolved: "resolved_ambiguous_write_as_absent" };
      }
      return { status: "ok" };
    }

    // outcome.kind === "ok"
    const parsed = verifyObjectPayload(key, outcome.bytes);
    if (!parsed.ok) {
      return {
        status: "violation",
        id: "object_payload_integrity",
        signature: "payload_corrupted",
        detail: {
          node,
          key,
          reason: parsed.reason,
          message: parsed.detail,
          receivedBytes: outcome.bytes.byteLength,
        },
      };
    }

    if (!model) {
      return {
        status: "violation",
        id: "object_payload_integrity",
        signature: "untracked_object_appeared",
        detail: {
          node,
          key,
          observedVersion: parsed.version,
          observedSha256: parsed.fullSha256,
        },
      };
    }

    // 1. Multipart atomicity: aborted or incomplete uploads must NEVER become visible.
    if (
      model.abortedVersions.has(parsed.version) ||
      model.activeUploadVersions.has(parsed.version)
    ) {
      return {
        status: "violation",
        id: "multipart_atomicity",
        signature: "uncommitted_or_aborted_multipart_visible",
        detail: {
          node,
          key,
          observedVersion: parsed.version,
          wasAborted: model.abortedVersions.has(parsed.version),
          wasStillUploading: model.activeUploadVersions.has(parsed.version),
        },
      };
    }

    // 2. Delete resurrection check.
    const matchedAmbiguous = model.ambiguousWrites.get(parsed.version);
    if (model.confirmedDeleted && !matchedAmbiguous && !model.staleWriteInFlight) {
      return {
        status: "violation",
        id: "no_delete_resurrection",
        signature: "deleted_object_resurrected",
        detail: {
          node,
          key,
          observedVersion: parsed.version,
          observedSha256: parsed.fullSha256,
        },
      };
    }

    // 3. Monotonic read-after-write version floor.
    if (parsed.version < model.minConfirmedVersion) {
      return {
        status: "violation",
        id: "read_after_write_durability",
        signature: "stale_version_read",
        detail: {
          node,
          key,
          observedVersion: parsed.version,
          minConfirmedVersion: model.minConfirmedVersion,
          confirmedVersion: model.confirmed?.version ?? null,
        },
      };
    }

    // 4. Match expected record (confirmed or ambiguous).
    const expected =
      model.confirmed && model.confirmed.version === parsed.version
        ? model.confirmed
        : matchedAmbiguous;
    if (!expected) {
      return {
        status: "violation",
        id: "object_payload_integrity",
        signature: "unexpected_object_version",
        detail: {
          node,
          key,
          observedVersion: parsed.version,
          confirmedVersion: model.confirmed?.version ?? null,
          ambiguousVersions: Array.from(model.ambiguousWrites.keys()),
        },
      };
    }

    if (expected.fullSha256 !== parsed.fullSha256 || expected.totalSize !== parsed.totalSize) {
      return {
        status: "violation",
        id: "object_payload_integrity",
        signature: "payload_hash_mismatch",
        detail: {
          node,
          key,
          version: parsed.version,
          expectedSha256: expected.fullSha256,
          observedSha256: parsed.fullSha256,
          expectedSize: expected.totalSize,
          observedSize: parsed.totalSize,
        },
      };
    }

    // Valid read! If we observed an ambiguous write, promote our monotonic floor so
    // subsequent quorum reads can never regress behind an already-observed version.
    let resolved: string | undefined;
    if (matchedAmbiguous) {
      model.minConfirmedVersion = Math.max(model.minConfirmedVersion, parsed.version);
      if (options.quiescent) {
        model.confirmed = matchedAmbiguous;
        model.confirmedDeleted = false;
        model.ambiguousDelete = false;
        model.staleDeleteInFlight = false;
        model.staleWriteInFlight = false;
        model.ambiguousWrites.clear();
        resolved = "resolved_ambiguous_write_as_committed";
      }
    } else if (options.quiescent && model.ambiguousDelete && model.confirmed) {
      model.ambiguousDelete = false;
      model.staleDeleteInFlight = false;
      resolved = "resolved_ambiguous_delete_as_aborted";
    }

    return resolved ? { status: "ok", resolved } : { status: "ok" };
  }

  verifyHeadResult(node: string, key: string, outcome: HeadOutcome): OracleVerdict {
    if (outcome.kind === "unreachable") {
      return { status: "postponed", reason: `node=${node} unreachable: ${outcome.reason}` };
    }
    if (outcome.kind === "http_error") {
      return {
        status: "postponed",
        reason: `node=${node} head http=${outcome.httpStatus} code=${outcome.errorCode ?? "none"}`,
      };
    }
    const model = this.keys.get(key);
    if (outcome.kind === "not_found") {
      if (model && model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
        return {
          status: "violation",
          id: "read_after_write_durability",
          signature: "lost_acknowledged_object_head",
          detail: {
            node,
            key,
            expectedVersion: model.confirmed.version,
            observed: "HEAD 404",
          },
        };
      }
      return { status: "ok" };
    }
    // HEAD 200 OK
    if (!model) {
      return {
        status: "violation",
        id: "object_payload_integrity",
        signature: "untracked_object_head",
        detail: { node, key, contentLength: outcome.contentLength ?? null },
      };
    }
    if (model.confirmedDeleted && model.ambiguousWrites.size === 0 && !model.staleWriteInFlight) {
      return {
        status: "violation",
        id: "no_delete_resurrection",
        signature: "deleted_object_resurrected_head",
        detail: { node, key, contentLength: outcome.contentLength ?? null },
      };
    }
    if (outcome.contentLength !== undefined) {
      const allowedSizes = new Set<number>();
      if (model.confirmed) allowedSizes.add(model.confirmed.totalSize);
      for (const w of model.ambiguousWrites.values()) {
        allowedSizes.add(w.totalSize);
      }
      if (allowedSizes.size > 0 && !allowedSizes.has(outcome.contentLength)) {
        return {
          status: "violation",
          id: "object_payload_integrity",
          signature: "head_content_length_mismatch",
          detail: {
            node,
            key,
            observedContentLength: outcome.contentLength,
            allowedSizes: Array.from(allowedSizes).sort((a, b) => a - b),
          },
        };
      }
    }
    return { status: "ok" };
  }

  verifyListResult(node: string, outcome: ListOutcome): OracleVerdict {
    if (outcome.kind === "unreachable") {
      return { status: "postponed", reason: `node=${node} unreachable: ${outcome.reason}` };
    }
    if (outcome.kind === "http_error") {
      return {
        status: "postponed",
        reason: `node=${node} list http=${outcome.httpStatus} code=${outcome.errorCode ?? "none"}`,
      };
    }

    const presentKeys = new Set<string>();
    for (const item of outcome.items) {
      presentKeys.add(item.key);
      const model = this.keys.get(item.key);
      if (
        model &&
        model.confirmedDeleted &&
        model.ambiguousWrites.size === 0 &&
        !model.staleWriteInFlight
      ) {
        return {
          status: "violation",
          id: "no_delete_resurrection",
          signature: "deleted_object_in_list",
          detail: {
            node,
            key: item.key,
            etag: item.etag,
            size: item.size,
          },
        };
      }
    }

    for (const [key, model] of this.keys) {
      if (model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
        if (!presentKeys.has(key)) {
          return {
            status: "violation",
            id: "read_after_write_durability",
            signature: "acknowledged_object_missing_from_list",
            detail: {
              node,
              key,
              expectedVersion: model.confirmed.version,
              listedCount: outcome.items.length,
            },
          };
        }
      }
    }

    return { status: "ok" };
  }

  /**
   * Pure quiescent cross-node convergence check (Rules 2 & 3):
   * - Postpones if fewer than `minNodes` nodes provided a snapshot (never treats unreachable as empty).
   * - Verifies every responding node returns the exact same set of keys, versions, sizes, and SHA-256 hashes.
   * - Verifies no confirmed key is missing and no confirmed-deleted key resurrected.
   */
  evaluateQuiescentConvergence(
    snapshots: Readonly<Record<string, NodeQuiescentSnapshot | null>>,
    minNodes = 3
  ): OracleVerdict {
    const entries = Object.entries(snapshots).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const available = entries
      .filter((entry): entry is [string, NodeQuiescentSnapshot] => entry[1] !== null)
      .map(([, snap]) => snap);

    if (available.length < minNodes) {
      return {
        status: "postponed",
        reason: `only ${available.length}/${minNodes} nodes responded during quiescent convergence check`,
      };
    }

    const canonicalizeSnapshot = (snap: NodeQuiescentSnapshot): string => {
      const sortedKeys = Object.keys(snap.objects).sort();
      return JSON.stringify(
        sortedKeys.map((k) => {
          const obj = snap.objects[k]!;
          return [k, obj.version, obj.size, obj.fullSha256];
        })
      );
    };

    const digests: Record<string, string> = {};
    const firstSnap = available[0]!;
    const firstDigest = canonicalizeSnapshot(firstSnap);
    digests[firstSnap.node] = firstDigest;

    for (let i = 1; i < available.length; i += 1) {
      const snap = available[i]!;
      const digest = canonicalizeSnapshot(snap);
      digests[snap.node] = digest;
      if (digest !== firstDigest) {
        return {
          status: "violation",
          id: "quiescent_node_convergence",
          signature: "replica_divergence",
          detail: {
            nodes: available.map((s) => s.node),
            referenceNode: firstSnap.node,
            divergentNode: snap.node,
            referenceKeys: Object.keys(firstSnap.objects).sort(),
            divergentKeys: Object.keys(snap.objects).sort(),
          },
        };
      }
    }

    // All nodes agree; cross-check the converged snapshot against every tracked key's invariants.
    for (const [key, model] of this.keys) {
      const observed = firstSnap.objects[key];
      if (!observed) {
        if (model.confirmed !== null && !model.ambiguousDelete && !model.staleDeleteInFlight) {
          return {
            status: "violation",
            id: "read_after_write_durability",
            signature: "lost_acknowledged_object_after_heal",
            detail: {
              key,
              expectedVersion: model.confirmed.version,
              expectedSha256: model.confirmed.fullSha256,
            },
          };
        }
      } else {
        if (
          model.abortedVersions.has(observed.version) ||
          model.activeUploadVersions.has(observed.version)
        ) {
          return {
            status: "violation",
            id: "multipart_atomicity",
            signature: "uncommitted_or_aborted_multipart_after_heal",
            detail: { key, observedVersion: observed.version },
          };
        }
        if (model.confirmedDeleted && model.ambiguousWrites.size === 0 && !model.staleWriteInFlight) {
          return {
            status: "violation",
            id: "no_delete_resurrection",
            signature: "deleted_object_resurrected_after_heal",
            detail: { key, observedVersion: observed.version, observedSha256: observed.fullSha256 },
          };
        }
        if (observed.version < model.minConfirmedVersion) {
          return {
            status: "violation",
            id: "read_after_write_durability",
            signature: "stale_version_after_heal",
            detail: {
              key,
              observedVersion: observed.version,
              minConfirmedVersion: model.minConfirmedVersion,
            },
          };
        }
      }
    }

    return { status: "ok" };
  }
}
