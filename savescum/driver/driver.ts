import * as sdk from "@jakubsokolowski/savescum";
import {
  LifecycleTracker,
  checkConvergence,
  noKeepAliveRetryHeaders,
} from "@jakubsokolowski/savescum";
import {
  GarageOracle,
  buildObjectPayload,
  payloadToRecord,
  splitPayloadIntoParts,
  verifyObjectPayload,
  type DeleteLogVerdict,
  type GetOutcome,
  type HeadOutcome,
  type ListOutcome,
  type NodeObjectDigest,
  type NodeQuiescentSnapshot,
  type ObjectVersionRecord,
  type OracleVerdict,
} from "./oracle.ts";
import { GarageS3Client, type S3Credentials } from "./s3_client.ts";

interface GarageNode {
  readonly name: string;
  readonly s3Url: string;
  readonly adminUrl: string;
  readonly rpcHostPort: string;
  nodeId?: string;
  advertisedAddr?: string;
}

interface ClusterStatusNode {
  readonly id: string;
  readonly isUp: boolean;
  readonly addr?: string | null;
  readonly hostname?: string | null;
}

interface ClusterStatusResponse {
  readonly layoutVersion: number;
  readonly nodes: readonly ClusterStatusNode[];
}

interface ClusterHealthResponse {
  readonly status: string;
  readonly knownNodes: number;
  readonly connectedNodes: number;
  readonly storageNodes: number;
  readonly storageNodesUp: number;
  readonly partitions: number;
  readonly partitionsQuorum: number;
  readonly partitionsAllOk: number;
}

interface NodeInfoResponse {
  readonly nodeId: string;
  readonly addr?: string | null;
  readonly hostname?: string | null;
}

interface MultiResponse<T> {
  readonly success: Record<string, T>;
  readonly error: Record<string, string>;
}

interface InspectObjectVersion {
  readonly uuid: string;
  readonly uploading: boolean;
  readonly aborted: boolean;
  readonly deleteMarker: boolean;
}

interface InspectObjectResponse {
  readonly bucketId: string;
  readonly key: string;
  readonly versions: readonly InspectObjectVersion[];
}

interface WorkloadState {
  step: number;
  stepsSinceConvergence: number;
  everSawFault: boolean;
  putCount: number;
  getVerifiedCount: number;
  multipartCompletedCount: number;
  deleteCount: number;
  postFaultOps: number;
}

const NODE_NAMES = (process.env.GARAGE_NODES ?? "garage1,garage2,garage3")
  .split(",")
  .map((s) => s.trim())
  .filter((s) => s.length > 0);
const S3_PORT = Number.parseInt(process.env.GARAGE_S3_PORT ?? "3900", 10);
const RPC_PORT = Number.parseInt(process.env.GARAGE_RPC_PORT ?? "3901", 10);
const ADMIN_PORT = Number.parseInt(process.env.GARAGE_ADMIN_PORT ?? "3903", 10);
const ADMIN_TOKEN = process.env.GARAGE_ADMIN_TOKEN ?? "savescum-garage-v2-admin-token";
const S3_REGION = process.env.GARAGE_REGION ?? "garage";
const BUCKET_NAME = process.env.GARAGE_BUCKET ?? "sim-bucket";

const NODES: GarageNode[] = NODE_NAMES.map((name) => ({
  name,
  s3Url: `http://${name}:${S3_PORT}`,
  adminUrl: `http://${name}:${ADMIN_PORT}`,
  rpcHostPort: `${name}:${RPC_PORT}`,
}));

// Bounded keyspace (20 keys) so overwrites, deletes, multipart uploads, and lists collide richly.
const KEY_POOL = Array.from({ length: 20 }, (_, i) => `obj-${String(i).padStart(2, "0")}`);
const MAX_CONCURRENT_UPLOADS = 4;
const LAYOUT_CAPACITY_BYTES = 64 * 1024 * 1024; // 64 MiB per node (fits 128 MiB crash volumes)

const oracle = new GarageOracle();
const lifecycle = new LifecycleTracker<{ id: string; version: number }>();

let s3Client!: GarageS3Client;
let bucketId = "";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

async function adminRequest<T>(
  node: GarageNode,
  method: "GET" | "POST",
  path: string,
  body?: unknown,
  timeoutMs = 5000
): Promise<T> {
  const headers: Record<string, string> = {
    authorization: `Bearer ${ADMIN_TOKEN}`,
    connection: "close",
  };
  let payload: string | undefined;
  if (body !== undefined) {
    headers["content-type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const resp = await fetch(`${node.adminUrl}${path}`, {
    method,
    headers,
    body: payload,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`admin ${method} ${node.name}${path} failed (${resp.status}): ${text.slice(0, 200)}`);
  }
  return (text.length > 0 ? JSON.parse(text) : {}) as T;
}

async function probeAdminHttpAlive(node: GarageNode, timeoutMs = 2000): Promise<number | null> {
  try {
    const resp = await fetch(`${node.adminUrl}/health`, {
      method: "GET",
      headers: { connection: "close" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    await resp.body?.cancel().catch(() => {});
    return resp.status;
  } catch {
    return null;
  }
}

async function waitForAllAdminEndpoints(): Promise<void> {
  for (let attempt = 1; attempt <= 200; attempt += 1) {
    const statuses = await Promise.all(NODES.map((n) => probeAdminHttpAlive(n, 1500)));
    if (statuses.every((s) => s !== null)) {
      return;
    }
    await sleep(200);
  }
  throw new Error("Timed out waiting for Garage admin endpoints to become reachable");
}

async function bootstrapCluster(): Promise<{ credentials: S3Credentials; bucketId: string }> {
  await waitForAllAdminEndpoints();

  // 1. Discover every node's full ID and advertised RPC address.
  for (const node of NODES) {
    let discovered = false;
    for (let attempt = 1; attempt <= 60; attempt += 1) {
      try {
        const res = await adminRequest<MultiResponse<NodeInfoResponse>>(
          node,
          "GET",
          "/v2/GetNodeInfo?node=self"
        );
        const entry = Object.entries(res.success)[0];
        if (entry) {
          const [id, info] = entry;
          node.nodeId = info.nodeId || id;
          node.advertisedAddr = info.addr ?? node.rpcHostPort;
          discovered = true;
          break;
        }
      } catch {
        // retry
      }
      await sleep(200);
    }
    if (!discovered || !node.nodeId) {
      throw new Error(`Failed to discover node ID for ${node.name}`);
    }
  }

  const primary = NODES[0]!;

  // 2. Connect all 3 nodes into a full mesh.
  const peerSpecs = NODES.map((n) => `${n.nodeId}@${n.advertisedAddr ?? n.rpcHostPort}`);
  for (let attempt = 1; attempt <= 60; attempt += 1) {
    try {
      await adminRequest(primary, "POST", "/v2/ConnectClusterNodes", peerSpecs.slice(1));
      if (NODES.length >= 3) {
        await adminRequest(NODES[1]!, "POST", "/v2/ConnectClusterNodes", [peerSpecs[2]!]);
      }
      const status = await adminRequest<ClusterStatusResponse>(primary, "GET", "/v2/GetClusterStatus");
      const upCount = status.nodes.filter((n) => n.isUp).length;
      if (upCount >= NODES.length) {
        break;
      }
    } catch {
      // retry until peers connect
    }
    await sleep(250);
  }

  // 3. Assign layout roles (zone dc1, capacity 64 MiB) and apply layout v1.
  const initialStatus = await adminRequest<ClusterStatusResponse>(
    primary,
    "GET",
    "/v2/GetClusterStatus"
  );
  if (initialStatus.layoutVersion === 0) {
    await adminRequest(primary, "POST", "/v2/UpdateClusterLayout", {
      roles: NODES.map((n) => ({
        id: n.nodeId!,
        zone: "dc1",
        capacity: LAYOUT_CAPACITY_BYTES,
        tags: [n.name],
      })),
    });
    await adminRequest(primary, "POST", "/v2/ApplyClusterLayout", { version: 1 });
  }

  // 4. Wait until ALL 3 nodes report layoutVersion >= 1 and healthy across all partitions.
  let allHealthy = false;
  for (let attempt = 1; attempt <= 120; attempt += 1) {
    let okCount = 0;
    for (const node of NODES) {
      try {
        const [status, health] = await Promise.all([
          adminRequest<ClusterStatusResponse>(node, "GET", "/v2/GetClusterStatus", undefined, 2500),
          adminRequest<ClusterHealthResponse>(node, "GET", "/v2/GetClusterHealth", undefined, 2500),
        ]);
        if (
          status.layoutVersion >= 1 &&
          health.status === "healthy" &&
          health.storageNodesUp >= NODES.length &&
          health.partitions > 0 &&
          health.partitionsAllOk === health.partitions
        ) {
          okCount += 1;
        }
      } catch {
        // retry
      }
    }
    if (okCount === NODES.length) {
      allHealthy = true;
      break;
    }
    await sleep(250);
  }
  if (!allHealthy) {
    throw new Error("Timed out waiting for all 3 Garage nodes to report layout v1 and healthy");
  }

  // 5. Create API key, create sim-bucket, and grant read/write/owner permissions.
  const keyResp = await adminRequest<{
    accessKeyId: string;
    secretAccessKey?: string;
  }>(primary, "POST", "/v2/CreateKey", {
    name: "sim-driver-key",
    neverExpires: true,
    allow: { createBucket: false },
  });
  if (!keyResp.accessKeyId || !keyResp.secretAccessKey) {
    throw new Error("Garage CreateKey did not return accessKeyId and secretAccessKey");
  }

  const bucketResp = await adminRequest<{ id: string }>(primary, "POST", "/v2/CreateBucket", {
    globalAlias: BUCKET_NAME,
  });
  if (!bucketResp.id) {
    throw new Error("Garage CreateBucket did not return bucket id");
  }

  await adminRequest(primary, "POST", "/v2/AllowBucketKey", {
    bucketId: bucketResp.id,
    accessKeyId: keyResp.accessKeyId,
    permissions: { read: true, write: true, owner: true },
  });

  const credentials: S3Credentials = {
    accessKeyId: keyResp.accessKeyId,
    secretAccessKey: keyResp.secretAccessKey,
    region: S3_REGION,
  };

  // 6. Verify S3 API readiness on ALL 3 nodes so key/bucket metadata is replicated before setupComplete.
  const probeClient = new GarageS3Client({
    credentials,
    bucket: BUCKET_NAME,
    timeoutMs: 3000,
    prepareMutatingHeaders: noKeepAliveRetryHeaders,
  });

  let s3Ready = false;
  for (let attempt = 1; attempt <= 80; attempt += 1) {
    let okNodes = 0;
    for (const node of NODES) {
      try {
        const res = await probeClient.listObjectsV2(node.s3Url, { maxKeys: 10, timeoutMs: 2500 });
        if (res.ok) {
          okNodes += 1;
        }
      } catch {
        // retry until metadata table sync finishes
      }
    }
    if (okNodes === NODES.length) {
      s3Ready = true;
      break;
    }
    await sleep(200);
  }
  if (!s3Ready) {
    throw new Error("Timed out waiting for S3 ListObjectsV2 readiness on all 3 Garage nodes");
  }

  return { credentials, bucketId: bucketResp.id };
}

function reportVerdict(verdict: OracleVerdict, passAssertionId?: string): boolean {
  if (verdict.status === "violation") {
    sdk.always(verdict.id, false, verdict.detail, { signature: verdict.signature });
    return false;
  }
  if (verdict.status === "ok" && passAssertionId) {
    sdk.always(passAssertionId, true);
  }
  return verdict.status === "ok";
}

async function refreshFaultObserved(state: WorkloadState): Promise<void> {
  if (state.everSawFault) {
    return;
  }
  const fs = await sdk.faultState();
  if (!fs.available) {
    return;
  }
  const anyInjected =
    fs.globalEverInjected.length > 0 ||
    Object.values(fs.everInjectedMap).some((kinds) => kinds.length > 0);
  if (anyInjected) {
    state.everSawFault = true;
  }
}

async function checkDeleteLogViaAdmin(node: GarageNode, key: string): Promise<DeleteLogVerdict> {
  if (!bucketId) {
    return "unknown";
  }
  try {
    const query = `bucketId=${encodeURIComponent(bucketId)}&key=${encodeURIComponent(key)}`;
    const info = await adminRequest<InspectObjectResponse>(
      node,
      "GET",
      `/v2/InspectObject?${query}`,
      undefined,
      2500
    );
    const activeNonDeleted = info.versions.some(
      (v) => !v.uploading && !v.aborted && !v.deleteMarker
    );
    const hasDeleteMarker = info.versions.some((v) => v.deleteMarker);
    if (hasDeleteMarker && !activeNonDeleted) {
      return "deleted";
    }
    if (activeNonDeleted) {
      return "not_deleted";
    }
    return info.versions.length === 0 ? "deleted" : "unknown";
  } catch {
    return "unknown";
  }
}

async function performGetAndVerify(
  node: GarageNode,
  key: string,
  options: { quiescent?: boolean } = {}
): Promise<OracleVerdict> {
  let outcome: GetOutcome;
  try {
    const res = await s3Client.getObject(node.s3Url, key);
    if (res.ok) {
      outcome = { kind: "ok", bytes: res.body, etag: res.etag };
    } else if (res.status === 404 && (!res.errorCode || res.errorCode === "NoSuchKey")) {
      outcome = { kind: "not_found" };
    } else {
      outcome = { kind: "http_error", httpStatus: res.status, errorCode: res.errorCode };
    }
  } catch (err) {
    outcome = { kind: "unreachable", reason: errorMessage(err) };
  }

  const verdict = oracle.verifyGetResult(node.name, key, outcome, options);
  reportVerdict(verdict, "read_after_write_durability");
  if (verdict.status === "ok" && outcome.kind === "ok") {
    sdk.reachable("get_verified");
  }
  return verdict;
}

async function captureNodeQuiescentSnapshot(
  node: GarageNode
): Promise<NodeQuiescentSnapshot | null> {
  // Verify node health endpoint first (unauthenticated, fast).
  const healthStatus = await probeAdminHttpAlive(node, 2000);
  if (healthStatus !== 200) {
    return null;
  }

  let listRes;
  try {
    listRes = await s3Client.listObjectsV2(node.s3Url, { maxKeys: 1000, timeoutMs: 2500 });
  } catch {
    return null;
  }
  if (!listRes.ok || listRes.isTruncated) {
    return null;
  }

  const objects: Record<string, NodeObjectDigest> = {};
  const fetched = await Promise.all(
    listRes.items.map(async (item) => {
      try {
        const getRes = await s3Client.getObject(node.s3Url, item.key, 2500);
        return { item, getRes };
      } catch {
        return { item, getRes: null };
      }
    })
  );
  for (const { item, getRes } of fetched) {
    if (!getRes || !getRes.ok) {
      return null;
    }
    const parsed = verifyObjectPayload(item.key, getRes.body);
    if (!parsed.ok) {
      sdk.always(
        "object_payload_integrity",
        false,
        {
          node: node.name,
          key: item.key,
          reason: parsed.reason,
          message: parsed.detail,
        },
        { signature: "payload_corrupted" }
      );
      return null;
    }
    objects[item.key] = {
      key: item.key,
      size: parsed.totalSize,
      etag: item.etag,
      fullSha256: parsed.fullSha256,
      version: parsed.version,
    };
  }

  return { node: node.name, objects };
}

function pickDifferentNode(current: GarageNode, drawChoice: <T>(items: readonly T[]) => T): GarageNode {
  const others = NODES.filter((n) => n.name !== current.name);
  return others.length > 0 ? drawChoice(others) : current;
}

async function main(): Promise<void> {
  const { credentials, bucketId: resolvedBucketId } = await bootstrapCluster();
  bucketId = resolvedBucketId;
  s3Client = new GarageS3Client({
    credentials,
    bucket: BUCKET_NAME,
    timeoutMs: 4000,
    prepareMutatingHeaders: noKeepAliveRetryHeaders,
  });

  // Pre-snapshot workload warmup (required when running libhegel).
  const prepared = await sdk.prepareWorkload();

  sdk.setupComplete();
  sdk.reachable("setup_complete");
  await sdk.flush();

  await sdk.runWorkload<WorkloadState>({
    prepared,
    initialState: () => ({
      step: 0,
      stepsSinceConvergence: 0,
      everSawFault: false,
      putCount: 0,
      getVerifiedCount: 0,
      multipartCompletedCount: 0,
      deleteCount: 0,
      postFaultOps: 0,
    }),
    rules: {
      put_object: {
        weight: 28,
        probability: 1.0,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          // Avoid overwriting a key with an open MPU so Garage's CreateMultipartUpload timestamp
          // contract stays deterministic.
          const eligibleKeys = KEY_POOL.filter((k) => !oracle.hasOpenUploadForKey(k));
          ctx.assume(eligibleKeys.length > 0);
          const key = ctx.drawChoice(eligibleKeys);
          const node = ctx.drawChoice(NODES);

          // Exercise inline (<3 KiB), single-block (3.5-10 KiB), and multi-block (>16 KiB) paths.
          const sizeClass = ctx.drawChoice(["inline", "single_block", "multi_block"] as const);
          const bodySize =
            sizeClass === "inline"
              ? ctx.drawInt(64, 1024)
              : sizeClass === "single_block"
                ? ctx.drawInt(3500, 10000)
                : ctx.drawInt(17000, 24000);

          const version = oracle.nextVersion();
          const spec = buildObjectPayload(key, version, "put", bodySize);
          const record: ObjectVersionRecord = payloadToRecord(spec);

          try {
            const res = await s3Client.putObject(node.s3Url, key, spec.bytes);
            if (res.ok) {
              oracle.recordPutConfirmed(payloadToRecord(spec, res.etag));
              lifecycle.markCreated(key, { id: key, version });
              state.putCount += 1;
              sdk.reachable("put_ok");
              sdk.reachable(`put_${sizeClass}_ok`);
              sdk.explore("put_node", node.name);
              sdk.maximize("active_objects", oracle.confirmedActiveKeys().length);
              if (state.everSawFault) {
                state.postFaultOps += 1;
                sdk.reachable("post_fault_put");
                sdk.maximize("post_fault_ops", state.postFaultOps);
              }
              // Immediate cross-node read-after-write check on a different Garage node.
              const readNode = pickDifferentNode(node, (items) => ctx.drawChoice(items));
              const verdict = await performGetAndVerify(readNode, key);
              if (verdict.status === "ok") {
                state.getVerifiedCount += 1;
                sdk.maximize("verified_reads", state.getVerifiedCount);
              }
            } else if (res.status >= 500 || res.status === 408 || res.status === 429) {
              // Rule 1: 5xx/timeout mutation may have committed or rolled back on the server.
              oracle.recordPutAmbiguous(record);
              sdk.explore("put_ambiguous_http", String(res.status));
            } else {
              sdk.explore("put_rejected_http", `${res.status}_${res.errorCode ?? "unknown"}`);
            }
          } catch {
            // Rule 1: connection reset / timeout -> indeterminate.
            oracle.recordPutAmbiguous(record);
            sdk.explore("put_ambiguous_net", node.name);
          }
        },
      },

      get_object: {
        weight: 22,
        probability: 0.95,
        when: () => oracle.trackedKeys().length > 0,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const tracked = oracle.trackedKeys();
          ctx.assume(tracked.length > 0);
          const key = ctx.drawChoice(tracked);
          const node = ctx.drawChoice(NODES);

          const verdict = await performGetAndVerify(node, key);
          if (verdict.status === "ok") {
            state.getVerifiedCount += 1;
            sdk.maximize("verified_reads", state.getVerifiedCount);
          }
        },
      },

      head_object: {
        weight: 10,
        probability: 0.8,
        when: () => oracle.trackedKeys().length > 0,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const tracked = oracle.trackedKeys();
          ctx.assume(tracked.length > 0);
          const key = ctx.drawChoice(tracked);
          const node = ctx.drawChoice(NODES);

          let outcome: HeadOutcome;
          try {
            const res = await s3Client.headObject(node.s3Url, key);
            if (res.ok) {
              outcome = { kind: "ok", contentLength: res.contentLength, etag: res.etag };
            } else if (res.status === 404) {
              outcome = { kind: "not_found" };
            } else {
              outcome = { kind: "http_error", httpStatus: res.status, errorCode: res.errorCode };
            }
          } catch (err) {
            outcome = { kind: "unreachable", reason: errorMessage(err) };
          }

          const verdict = oracle.verifyHeadResult(node.name, key, outcome);
          reportVerdict(verdict, "head_object_consistent");
          if (verdict.status === "ok" && outcome.kind === "ok") {
            sdk.reachable("head_verified");
          }
        },
      },

      delete_object: {
        weight: 14,
        probability: 0.9,
        when: () =>
          oracle
            .trackedKeys()
            .some((k) => !oracle.hasOpenUploadForKey(k)),
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const active = oracle
            .confirmedActiveKeys()
            .filter((k) => !oracle.hasOpenUploadForKey(k));
          const fallback = oracle.trackedKeys().filter((k) => !oracle.hasOpenUploadForKey(k));
          const pool = active.length > 0 ? active : fallback;
          ctx.assume(pool.length > 0);
          const key = ctx.drawChoice(pool);
          const node = ctx.drawChoice(NODES);

          try {
            const res = await s3Client.deleteObject(node.s3Url, key);
            if (res.ok || res.status === 204) {
              oracle.recordDeleteConfirmed(key);
              lifecycle.markDeleted(key);
              state.deleteCount += 1;
              sdk.reachable("delete_ok");
              sdk.explore("delete_node", node.name);
            } else if (res.status === 404) {
              // Rule 5: reconcile any unexpected DELETE 404 via server metadata before flagging loss.
              const logVerdict = await checkDeleteLogViaAdmin(node, key);
              const lcClass = lifecycle.classifyDelete404(key, logVerdict);
              const oracleClass = oracle.classifyDelete404(key, logVerdict);
              if (lcClass === "possible_loss" || oracleClass === "possible_loss") {
                sdk.always(
                  "read_after_write_durability",
                  false,
                  { node: node.name, key, reason: "delete_404_not_deleted_in_log" },
                  { signature: "delete_404_possible_loss" }
                );
              }
            } else if (res.status >= 500 || res.status === 408 || res.status === 429) {
              oracle.recordDeleteAmbiguous(key);
              lifecycle.markDeleteAmbiguous(key);
              sdk.explore("delete_ambiguous_http", String(res.status));
            }
          } catch {
            oracle.recordDeleteAmbiguous(key);
            lifecycle.markDeleteAmbiguous(key);
            sdk.explore("delete_ambiguous_net", node.name);
          }
        },
      },

      list_objects: {
        weight: 10,
        probability: 0.85,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const node = ctx.drawChoice(NODES);
          let outcome: ListOutcome;
          try {
            const res = await s3Client.listObjectsV2(node.s3Url, { maxKeys: 1000 });
            if (res.ok && !res.isTruncated) {
              outcome = { kind: "ok", items: res.items };
            } else if (res.ok && res.isTruncated) {
              outcome = { kind: "unreachable", reason: "list_truncated" };
            } else {
              outcome = { kind: "http_error", httpStatus: res.status, errorCode: res.errorCode };
            }
          } catch (err) {
            outcome = { kind: "unreachable", reason: errorMessage(err) };
          }

          const verdict = oracle.verifyListResult(node.name, outcome);
          reportVerdict(verdict, "list_objects_consistent");
          if (verdict.status === "ok" && outcome.kind === "ok") {
            sdk.reachable("list_ok");
            // Report when the invariant was really checked, i.e. when a confirmed-deleted key could
            // have been listed, so that its absence of failures is not vacuous.
            if (oracle.confirmedDeletedKeys().length > 0) {
              sdk.always("no_delete_resurrection", true);
            }
          }
        },
      },

      multipart_start: {
        weight: 8,
        probability: 0.9,
        when: () => oracle.getOpenUploads().length < MAX_CONCURRENT_UPLOADS,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const eligibleKeys = KEY_POOL.filter((k) => !oracle.hasOpenUploadForKey(k));
          ctx.assume(eligibleKeys.length > 0);
          const key = ctx.drawChoice(eligibleKeys);
          const node = ctx.drawChoice(NODES);

          const partCount = ctx.drawInt(2, 3);
          const totalBodySize = ctx.drawInt(17500, 26000);
          const version = oracle.nextVersion();
          const spec = buildObjectPayload(key, version, "multipart", totalBodySize);
          const parts = splitPayloadIntoParts(spec.bytes, partCount);

          try {
            const res = await s3Client.createMultipartUpload(node.s3Url, key);
            if (res.ok && res.uploadId) {
              oracle.recordMultipartCreated(res.uploadId, payloadToRecord(spec), parts);
              sdk.reachable("multipart_create_ok");
              sdk.explore("multipart_start_node", node.name);
            }
          } catch {
            // Unconfirmed initiation never exposes a version.
          }
        },
      },

      multipart_upload_part: {
        weight: 12,
        probability: 0.9,
        when: () => oracle.getOpenUploads().length > 0,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const open = oracle.getOpenUploads();
          ctx.assume(open.length > 0);
          const upload = ctx.drawChoice(open);

          const pendingNumbers: number[] = [];
          for (let i = 1; i <= upload.plannedParts.length; i += 1) {
            if (!upload.uploadedParts.has(i)) {
              pendingNumbers.push(i);
            }
          }
          const partNumber =
            pendingNumbers.length > 0
              ? pendingNumbers[0]!
              : ctx.drawInt(1, upload.plannedParts.length);
          const payload = upload.plannedParts[partNumber - 1]!;
          const node = ctx.drawChoice(NODES);

          try {
            const res = await s3Client.uploadPart(
              node.s3Url,
              upload.key,
              upload.uploadId,
              partNumber,
              payload
            );
            if (res.ok && res.etag) {
              oracle.recordMultipartPartUploaded(
                upload.uploadId,
                partNumber,
                res.etag,
                payload.byteLength
              );
              sdk.reachable("multipart_part_ok");
            }
          } catch {
            // Part upload failure leaves upload uncommitted; can retry on next step.
          }
        },
      },

      multipart_complete: {
        weight: 10,
        probability: 0.9,
        when: () =>
          oracle
            .getOpenUploads()
            .some((u) => u.uploadedParts.size === u.plannedParts.length),
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const ready = oracle
            .getOpenUploads()
            .filter((u) => u.uploadedParts.size === u.plannedParts.length);
          ctx.assume(ready.length > 0);
          const upload = ctx.drawChoice(ready);
          const node = ctx.drawChoice(NODES);
          const parts = Array.from(upload.uploadedParts.values()).sort(
            (a, b) => a.partNumber - b.partNumber
          );

          try {
            const res = await s3Client.completeMultipartUpload(
              node.s3Url,
              upload.key,
              upload.uploadId,
              parts
            );
            if (res.ok) {
              oracle.recordMultipartCompleteConfirmed(upload.uploadId, res.etag);
              lifecycle.markCreated(upload.key, { id: upload.key, version: upload.version });
              state.multipartCompletedCount += 1;
              sdk.reachable("multipart_complete_ok");
              sdk.maximize("completed_multiparts", state.multipartCompletedCount);
              if (state.everSawFault) {
                state.postFaultOps += 1;
                sdk.reachable("post_fault_put");
              }
              // Immediately verify exact concatenated part bytes from another node.
              const readNode = pickDifferentNode(node, (items) => ctx.drawChoice(items));
              await performGetAndVerify(readNode, upload.key);
            } else if (res.status >= 500 || res.status === 408 || res.status === 429) {
              oracle.recordMultipartCompleteAmbiguous(upload.uploadId);
              sdk.explore("multipart_complete_ambiguous", String(res.status));
            } else {
              oracle.recordMultipartCompleteRejected(upload.uploadId);
              sdk.explore("multipart_complete_rejected", `${res.status}_${res.errorCode ?? "none"}`);
            }
          } catch {
            oracle.recordMultipartCompleteAmbiguous(upload.uploadId);
            sdk.explore("multipart_complete_ambiguous", "net");
          }
        },
      },

      multipart_abort: {
        weight: 6,
        probability: 0.85,
        when: () => oracle.getOpenUploads().length > 0,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const open = oracle.getOpenUploads();
          ctx.assume(open.length > 0);
          const upload = ctx.drawChoice(open);
          const node = ctx.drawChoice(NODES);

          try {
            const res = await s3Client.abortMultipartUpload(
              node.s3Url,
              upload.key,
              upload.uploadId
            );
            if (res.ok || res.status === 204 || res.status === 404) {
              oracle.recordMultipartAbortConfirmed(upload.uploadId);
              sdk.reachable("multipart_abort_ok");
              // Verify aborted upload never became visible.
              await performGetAndVerify(node, upload.key);
            } else {
              oracle.recordMultipartAbortAmbiguous(upload.uploadId);
            }
          } catch {
            oracle.recordMultipartAbortAmbiguous(upload.uploadId);
          }
        },
      },

      admin_health_and_repair: {
        weight: 3,
        probability: 0.7,
        apply: async (ctx, state) => {
          state.step += 1;
          state.stepsSinceConvergence += 1;
          await refreshFaultObserved(state);

          const node = ctx.drawChoice(NODES);
          try {
            const health = await adminRequest<ClusterHealthResponse>(
              node,
              "GET",
              "/v2/GetClusterHealth",
              undefined,
              2500
            );
            sdk.explore("cluster_health_status", health.status);
            if (ctx.drawBool(0.5)) {
              const repairType = ctx.drawChoice(["tables", "blocks"] as const);
              await adminRequest(
                node,
                "POST",
                "/v2/LaunchRepairOperation?node=self",
                { repairType },
                2500
              );
              sdk.reachable("repair_triggered");
              sdk.explore("repair_type", repairType);
            }
          } catch {
            // Admin endpoint unreachable under partition/restart is expected.
          }
        },
      },
    },
    invariants: {
      quiescent_convergence: {
        check: async (_ctx, state) => {
          if (state.stepsSinceConvergence < 30 || oracle.trackedKeys().length === 0) {
            return;
          }
          state.stepsSinceConvergence = 0;
          await refreshFaultObserved(state);

          await sdk.afterHealInvariant(
            "quiescent_node_convergence",
            async () => {
              const snapshots: Record<string, NodeQuiescentSnapshot | null> = {};
              const conv = await checkConvergence(
                NODES.map((node) => ({
                  replica: node.name,
                  probe: async () => {
                    const snap = await captureNodeQuiescentSnapshot(node);
                    snapshots[node.name] = snap;
                    return snap ? snap.objects : null;
                  },
                })),
                { minAvailable: NODES.length, timeoutMs: 0 }
              );

              if (conv.inconclusive) {
                return false;
              }
              if (!conv.converged) {
                return false;
              }

              // All 3 nodes responded with identical object sets & payload hashes.
              // Validate against the oracle BEFORE clearing pre-heal in-flight race flags.
              const verdict = oracle.evaluateQuiescentConvergence(snapshots, NODES.length);
              if (verdict.status === "violation") {
                sdk.always(verdict.id, false, verdict.detail, { signature: verdict.signature });
                return false;
              }
              if (verdict.status === "postponed") {
                return false;
              }

              // Resolve any remaining ambiguous writes/deletes cleanly against the converged state.
              const primary = NODES[0]!;
              const convergedObjects = snapshots[primary.name]?.objects ?? {};
              for (const key of oracle.trackedKeys()) {
                if (oracle.hasPendingDelete(key) || oracle.hasAmbiguousWrite(key)) {
                  const res = await performGetAndVerify(primary, key, { quiescent: true });
                  if (res.status === "violation") {
                    return false;
                  }
                  if (res.status === "ok" && res.resolved) {
                    if (res.resolved === "resolved_ambiguous_delete_as_deleted") {
                      lifecycle.reconcileDeleted(key);
                    } else if (res.resolved === "resolved_ambiguous_write_as_committed") {
                      const obj = convergedObjects[key];
                      if (obj) {
                        lifecycle.markCreated(key, { id: key, version: obj.version });
                      }
                    }
                  }
                }
              }

              oracle.onClusterHealed();
              sdk.reachable("post_heal_converged");
              sdk.sometimes("post_heal_converged_after_faults", state.everSawFault);
              return true;
            },
            {
              heal: true,
              settleMs: 2000,
              timeoutMs: 25000,
              pollIntervalMs: 500,
              signature: "quiescent_convergence_timeout",
            }
          );
        },
      },
    },
  });
}

main().catch((err) => {
  console.error("[garage-driver] fatal error:", err);
  process.exit(1);
});
