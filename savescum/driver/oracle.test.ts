import { describe, expect, test } from "bun:test";
import {
  GarageOracle,
  buildObjectPayload,
  payloadToRecord,
  splitPayloadIntoParts,
  verifyObjectPayload,
  type NodeQuiescentSnapshot,
} from "./oracle.ts";
import {
  buildCanonicalQueryString,
  buildCompleteMultipartUploadXml,
  parseCompleteMultipartUploadXml,
  parseCreateMultipartUploadXml,
  parseListObjectsV2Xml,
  parseS3ErrorXml,
  signS3Request,
  uriEncodeRfc3986,
} from "./s3_client.ts";

describe("SigV4 & S3 XML helpers", () => {
  test("signs deterministic SigV4 request with sorted query and headers", () => {
    const signed = signS3Request({
      method: "GET",
      host: "garage1:3900",
      path: "/sim-bucket",
      query: { prefix: "obj/", "list-type": "2" },
      credentials: {
        accessKeyId: "GK0123456789abcdef",
        secretAccessKey: "0123456789abcdef0123456789abcdef",
        region: "garage",
      },
      amzDate: "20261220T221500Z",
    });

    expect(signed.urlPathAndQuery).toBe("/sim-bucket?list-type=2&prefix=obj%2F");
    expect(signed.headers["x-amz-date"]).toBe("20261220T221500Z");
    expect(signed.headers["x-amz-content-sha256"]).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    expect(signed.headers.authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=GK0123456789abcdef\/20261220\/garage\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/
    );

    // Deterministic repeatability
    const signed2 = signS3Request({
      method: "GET",
      host: "garage1:3900",
      path: "/sim-bucket",
      query: { "list-type": "2", prefix: "obj/" },
      credentials: {
        accessKeyId: "GK0123456789abcdef",
        secretAccessKey: "0123456789abcdef0123456789abcdef",
        region: "garage",
      },
      amzDate: "20261220T221500Z",
    });
    expect(signed2.headers.authorization).toBe(signed.headers.authorization);
  });

  test("excludes hop-by-hop connection header from SigV4 signed headers", () => {
    const signed = signS3Request({
      method: "DELETE",
      host: "garage2:3900",
      path: "/sim-bucket/obj-01",
      extraSignedHeaders: { Connection: "close", "X-Custom": "val" },
      credentials: {
        accessKeyId: "GKtest",
        secretAccessKey: "secret",
        region: "garage",
      },
      amzDate: "20261220T221500Z",
    });
    expect(signed.headers.authorization).not.toContain("connection");
    expect(signed.headers.authorization).toContain("x-custom");
  });

  test("encodes RFC 3986 URIs and parses S3 XML responses", () => {
    expect(uriEncodeRfc3986("/sim-bucket/a b~c.txt", false)).toBe("/sim-bucket/a%20b~c.txt");
    expect(buildCanonicalQueryString({ uploads: "" })).toBe("uploads=");

    const listXml = `<?xml version="1.0" encoding="UTF-8"?>
      <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
        <IsTruncated>true</IsTruncated>
        <NextContinuationToken>tok123</NextContinuationToken>
        <Contents><Key>obj-01</Key><ETag>&quot;abc123&quot;</ETag><Size>42</Size></Contents>
        <Contents><Key>obj-02</Key><ETag>"def456-2"</ETag><Size>9001</Size></Contents>
      </ListBucketResult>`;
    const parsed = parseListObjectsV2Xml(listXml);
    expect(parsed.isTruncated).toBe(true);
    expect(parsed.nextContinuationToken).toBe("tok123");
    expect(parsed.items).toEqual([
      { key: "obj-01", etag: "abc123", size: 42 },
      { key: "obj-02", etag: "def456-2", size: 9001 },
    ]);

    expect(
      parseCreateMultipartUploadXml(
        `<InitiateMultipartUploadResult><UploadId>deadbeef01</UploadId></InitiateMultipartUploadResult>`
      )
    ).toBe("deadbeef01");
    expect(
      parseCompleteMultipartUploadXml(
        `<CompleteMultipartUploadResult><ETag>&quot;etag-2&quot;</ETag></CompleteMultipartUploadResult>`
      )
    ).toBe("etag-2");
    expect(parseS3ErrorXml(`<Error><Code>NoSuchKey</Code><Message>Key not found</Message></Error>`)).toEqual({
      code: "NoSuchKey",
      message: "Key not found",
    });
    expect(
      buildCompleteMultipartUploadXml([
        { partNumber: 2, etag: '"bbb"' },
        { partNumber: 1, etag: "aaa" },
      ])
    ).toBe(
      `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"aaa"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"bbb"</ETag></Part></CompleteMultipartUpload>`
    );
  });
});

describe("GarageOracle payload integrity & durability", () => {
  test("verifies deterministic payloads and detects byte corruption or truncation", () => {
    const spec = buildObjectPayload("obj-01", 1, "put", 4096);
    const ok = verifyObjectPayload("obj-01", spec.bytes);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.version).toBe(1);
      expect(ok.fullSha256).toBe(spec.fullSha256);
    }

    // Wrong key tag
    const wrongKey = verifyObjectPayload("obj-02", spec.bytes);
    expect(wrongKey.ok).toBe(false);

    // Flipped byte in body
    const flipped = new Uint8Array(spec.bytes);
    flipped[flipped.length - 1] = (flipped[flipped.length - 1]! ^ 0xff) & 0xff;
    const corrupt = verifyObjectPayload("obj-01", flipped);
    expect(corrupt.ok).toBe(false);

    // Truncated body
    const truncated = verifyObjectPayload("obj-01", spec.bytes.subarray(0, spec.bytes.length - 10));
    expect(truncated.ok).toBe(false);
  });

  test("detects lost acknowledged write, stale version read, and corrupted bytes", () => {
    const oracle = new GarageOracle();
    const v1 = buildObjectPayload("obj-01", oracle.nextVersion(), "put", 256);
    oracle.recordPutConfirmed(payloadToRecord(v1));

    const v2 = buildObjectPayload("obj-01", oracle.nextVersion(), "put", 512);
    oracle.recordPutConfirmed(payloadToRecord(v2));

    // Current version passes
    expect(oracle.verifyGetResult("garage2", "obj-01", { kind: "ok", bytes: v2.bytes }).status).toBe(
      "ok"
    );

    // Missing acknowledged object -> violation
    const lost = oracle.verifyGetResult("garage3", "obj-01", { kind: "not_found" });
    expect(lost.status).toBe("violation");
    if (lost.status === "violation") {
      expect(lost.signature).toBe("lost_acknowledged_object");
    }

    // Stale version v1 after v2 confirmed -> violation
    const stale = oracle.verifyGetResult("garage3", "obj-01", { kind: "ok", bytes: v1.bytes });
    expect(stale.status).toBe("violation");
    if (stale.status === "violation") {
      expect(stale.signature).toBe("stale_version_read");
    }

    // Corrupted bytes -> violation
    const corrupted = new Uint8Array(v2.bytes);
    corrupted[corrupted.length - 3] = (corrupted[corrupted.length - 3]! ^ 0x55) & 0xff;
    const corruptVerdict = oracle.verifyGetResult("garage1", "obj-01", {
      kind: "ok",
      bytes: corrupted,
    });
    expect(corruptVerdict.status).toBe("violation");
    if (corruptVerdict.status === "violation") {
      expect(corruptVerdict.signature).toBe("payload_corrupted");
    }
  });

  test("Rule 1: tracks ambiguous puts and promotes version floor once observed", () => {
    const oracle = new GarageOracle();
    const v1 = buildObjectPayload("obj-02", oracle.nextVersion(), "put", 200);
    oracle.recordPutConfirmed(payloadToRecord(v1));

    const v2 = buildObjectPayload("obj-02", oracle.nextVersion(), "put", 300);
    oracle.recordPutAmbiguous(payloadToRecord(v2));

    // Before observing v2, v1 is still allowed
    expect(oracle.verifyGetResult("garage1", "obj-02", { kind: "ok", bytes: v1.bytes }).status).toBe(
      "ok"
    );

    // Observing v2 is valid and promotes minConfirmedVersion to 2
    expect(oracle.verifyGetResult("garage2", "obj-02", { kind: "ok", bytes: v2.bytes }).status).toBe(
      "ok"
    );

    // After v2 was observed by a quorum read, regressing back to v1 is a violation!
    const regressed = oracle.verifyGetResult("garage3", "obj-02", { kind: "ok", bytes: v1.bytes });
    expect(regressed.status).toBe("violation");
    if (regressed.status === "violation") {
      expect(regressed.signature).toBe("stale_version_read");
    }
  });

  test("Rule 1 & Rule 5: handles ambiguous delete, delete resurrection, and keep-alive DELETE 404", () => {
    const oracle = new GarageOracle();
    const v1 = buildObjectPayload("obj-03", oracle.nextVersion(), "put", 256);
    oracle.recordPutConfirmed(payloadToRecord(v1));

    // Ambiguous delete allows either 404 or v1 until quiescent resolution
    oracle.recordDeleteAmbiguous("obj-03");
    expect(oracle.verifyGetResult("garage1", "obj-03", { kind: "not_found" }).status).toBe("ok");
    expect(oracle.verifyGetResult("garage2", "obj-03", { kind: "ok", bytes: v1.bytes }).status).toBe(
      "ok"
    );

    // Quiescent 404 resolves ambiguous delete as confirmed deleted
    const resolved = oracle.verifyGetResult(
      "garage1",
      "obj-03",
      { kind: "not_found" },
      { quiescent: true }
    );
    expect(resolved.status).toBe("ok");

    // Subsequent reappearance is delete resurrection!
    const resurrected = oracle.verifyGetResult("garage3", "obj-03", { kind: "ok", bytes: v1.bytes });
    expect(resurrected.status).toBe("violation");
    if (resurrected.status === "violation") {
      expect(resurrected.signature).toBe("deleted_object_resurrected");
    }

    // ListObjectsV2 containing a confirmed-deleted key is also delete resurrection!
    const listResurrected = oracle.verifyListResult("garage3", {
      kind: "ok",
      items: [{ key: "obj-03", etag: "abc", size: v1.totalSize }],
    });
    expect(listResurrected.status).toBe("violation");
    if (listResurrected.status === "violation") {
      expect(listResurrected.signature).toBe("deleted_object_in_list");
    }

    // Rule 5 keep-alive DELETE 404 classification
    const v2 = buildObjectPayload("obj-04", oracle.nextVersion(), "put", 128);
    oracle.recordPutConfirmed(payloadToRecord(v2));
    expect(oracle.classifyDelete404("obj-04", "not_deleted")).toBe("possible_loss");
    expect(oracle.classifyDelete404("obj-04", "unknown")).toBe("ambiguous");
    expect(oracle.hasPendingDelete("obj-04")).toBe(true);
    expect(oracle.classifyDelete404("obj-04", "deleted")).toBe("reconciled_deleted");
    expect(oracle.confirmedDeletedKeys()).toContain("obj-04");
  });

  test("enforces multipart upload atomicity for incomplete, aborted, and completed uploads", () => {
    const oracle = new GarageOracle();
    const spec = buildObjectPayload("obj-mp", oracle.nextVersion(), "multipart", 18000);
    const parts = splitPayloadIntoParts(spec.bytes, 3);
    expect(parts.length).toBe(3);
    expect(Buffer.concat(parts)).toEqual(Buffer.from(spec.bytes));

    oracle.recordMultipartCreated("upload-1", payloadToRecord(spec), parts);
    oracle.recordMultipartPartUploaded("upload-1", 1, "etag1", parts[0]!.byteLength);

    // Incomplete upload must NEVER be visible
    const premature = oracle.verifyGetResult("garage1", "obj-mp", {
      kind: "ok",
      bytes: spec.bytes,
    });
    expect(premature.status).toBe("violation");
    if (premature.status === "violation") {
      expect(premature.signature).toBe("uncommitted_or_aborted_multipart_visible");
    }

    // Abort upload -> must NEVER become visible even after abort
    oracle.recordMultipartAbortConfirmed("upload-1");
    const afterAbort = oracle.verifyGetResult("garage2", "obj-mp", {
      kind: "ok",
      bytes: spec.bytes,
    });
    expect(afterAbort.status).toBe("violation");
    if (afterAbort.status === "violation") {
      expect(afterAbort.signature).toBe("uncommitted_or_aborted_multipart_visible");
    }

    // New multipart upload that completes cleanly -> exact concatenated bytes accepted
    const spec2 = buildObjectPayload("obj-mp", oracle.nextVersion(), "multipart", 19000);
    const parts2 = splitPayloadIntoParts(spec2.bytes, 2);
    oracle.recordMultipartCreated("upload-2", payloadToRecord(spec2), parts2);
    oracle.recordMultipartPartUploaded("upload-2", 1, "e1", parts2[0]!.byteLength);
    oracle.recordMultipartPartUploaded("upload-2", 2, "e2", parts2[1]!.byteLength);
    oracle.recordMultipartCompleteConfirmed("upload-2", "final-2");

    expect(
      oracle.verifyGetResult("garage3", "obj-mp", { kind: "ok", bytes: spec2.bytes }).status
    ).toBe("ok");
  });

  test("Rule 2: postpones verdicts when node or telemetry is unreachable, and flags real divergence", () => {
    const oracle = new GarageOracle();
    const v1 = buildObjectPayload("obj-10", oracle.nextVersion(), "put", 1024);
    oracle.recordPutConfirmed(payloadToRecord(v1));

    // Unreachable node or 503 on GET/HEAD/LIST -> postponed (NEVER violation)
    expect(
      oracle.verifyGetResult("garage1", "obj-10", { kind: "unreachable", reason: "ECONNREFUSED" })
        .status
    ).toBe("postponed");
    expect(
      oracle.verifyGetResult("garage1", "obj-10", {
        kind: "http_error",
        httpStatus: 503,
        errorCode: "ServiceUnavailable",
      }).status
    ).toBe("postponed");
    expect(
      oracle.verifyHeadResult("garage1", "obj-10", { kind: "unreachable", reason: "timeout" })
        .status
    ).toBe("postponed");
    expect(
      oracle.verifyListResult("garage1", { kind: "http_error", httpStatus: 500 }).status
    ).toBe("postponed");

    // Quiescent convergence with 1 unreachable node -> postponed
    const snapA: NodeQuiescentSnapshot = {
      node: "garage1",
      objects: {
        "obj-10": {
          key: "obj-10",
          size: v1.totalSize,
          etag: "e1",
          fullSha256: v1.fullSha256,
          version: v1.version,
        },
      },
    };
    const snapB: NodeQuiescentSnapshot = {
      node: "garage2",
      objects: { ...snapA.objects },
    };
    const postponedConv = oracle.evaluateQuiescentConvergence(
      { garage1: snapA, garage2: snapB, garage3: null },
      3
    );
    expect(postponedConv.status).toBe("postponed");

    // All 3 nodes agree -> ok
    const snapC: NodeQuiescentSnapshot = {
      node: "garage3",
      objects: { ...snapA.objects },
    };
    expect(
      oracle.evaluateQuiescentConvergence({ garage1: snapA, garage2: snapB, garage3: snapC }, 3)
        .status
    ).toBe("ok");

    // 1 node diverges -> violation
    const snapDiverged: NodeQuiescentSnapshot = {
      node: "garage3",
      objects: {},
    };
    const diverged = oracle.evaluateQuiescentConvergence(
      { garage1: snapA, garage2: snapB, garage3: snapDiverged },
      3
    );
    expect(diverged.status).toBe("violation");
    if (diverged.status === "violation") {
      expect(diverged.signature).toBe("replica_divergence");
    }
  });

  test("handles pre-heal stale in-flight delete race without false-positiving on convergence", () => {
    const oracle = new GarageOracle();
    const v1 = buildObjectPayload("obj-race", oracle.nextVersion(), "put", 128);
    oracle.recordPutConfirmed(payloadToRecord(v1));
    // Delete times out (still in flight on delayed node)
    oracle.recordDeleteAmbiguous("obj-race");
    // New put succeeds before heal
    const v2 = buildObjectPayload("obj-race", oracle.nextVersion(), "put", 128);
    oracle.recordPutConfirmed(payloadToRecord(v2));

    // Suppose the delayed delete won after v2, so all 3 nodes converge on empty bucket.
    const emptySnap = (node: string): NodeQuiescentSnapshot => ({ node, objects: {} });
    expect(
      oracle.evaluateQuiescentConvergence(
        { garage1: emptySnap("garage1"), garage2: emptySnap("garage2"), garage3: emptySnap("garage3") },
        3
      ).status
    ).toBe("ok");

    // Quiescent read resolves it cleanly as deleted, then onClusterHealed clears race flag.
    const resolved = oracle.verifyGetResult(
      "garage1",
      "obj-race",
      { kind: "not_found" },
      { quiescent: true }
    );
    expect(resolved.status).toBe("ok");
    oracle.onClusterHealed();

    // After resolution, reappearance is strictly caught as delete resurrection!
    const resurrected = oracle.verifyGetResult("garage2", "obj-race", { kind: "ok", bytes: v2.bytes });
    expect(resurrected.status).toBe("violation");
    if (resurrected.status === "violation") {
      expect(resurrected.signature).toBe("deleted_object_resurrected");
    }
  });
});
