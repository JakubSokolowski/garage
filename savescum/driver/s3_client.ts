import { createHash, createHmac } from "node:crypto";

export interface S3Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly region: string;
}

export interface S3RequestSignInput {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly payload?: Uint8Array | string;
  readonly contentType?: string;
  readonly extraSignedHeaders?: Readonly<Record<string, string>>;
  readonly credentials: S3Credentials;
  /** Optional UTC timestamp in `YYYYMMDDTHHMMSSZ` format for deterministic tests. */
  readonly amzDate?: string;
}

export interface SignedS3Request {
  readonly urlPathAndQuery: string;
  readonly canonicalRequest: string;
  readonly stringToSign: string;
  readonly headers: Record<string, string>;
}

export interface ListedObject {
  readonly key: string;
  readonly etag: string;
  readonly size: number;
}

export interface ListObjectsV2Parsed {
  readonly items: ListedObject[];
  readonly isTruncated: boolean;
  readonly nextContinuationToken?: string;
}

export interface S3ErrorParsed {
  readonly code?: string;
  readonly message?: string;
}

export interface S3PutResult {
  readonly ok: boolean;
  readonly status: number;
  readonly etag?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3GetResult {
  readonly ok: boolean;
  readonly status: number;
  readonly body: Uint8Array;
  readonly etag?: string;
  readonly contentLength?: number;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3HeadResult {
  readonly ok: boolean;
  readonly status: number;
  readonly etag?: string;
  readonly contentLength?: number;
  readonly errorCode?: string;
}

export interface S3DeleteResult {
  readonly ok: boolean;
  readonly status: number;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3ListResult {
  readonly ok: boolean;
  readonly status: number;
  readonly items: ListedObject[];
  readonly isTruncated: boolean;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3CreateMultipartResult {
  readonly ok: boolean;
  readonly status: number;
  readonly uploadId?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3UploadPartResult {
  readonly ok: boolean;
  readonly status: number;
  readonly etag?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3CompleteMultipartResult {
  readonly ok: boolean;
  readonly status: number;
  readonly etag?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface S3AbortMultipartResult {
  readonly ok: boolean;
  readonly status: number;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface MultipartCompletedPart {
  readonly partNumber: number;
  readonly etag: string;
}

export type MutatingHeaderTransform = (
  headers: Readonly<Record<string, string>>
) => Record<string, string>;

export interface S3ClientConfig {
  readonly credentials: S3Credentials;
  readonly bucket: string;
  readonly timeoutMs?: number;
  /**
   * Applied to non-retry-safe mutating requests (`PUT`/`POST`/`DELETE`) AFTER SigV4 signing.
   * Pass `noKeepAliveRetryHeaders` from `@jakubsokolowski/savescum` to prevent Bun/HTTP1.1
   * transparent retries on reset keep-alive sockets (Rule 5).
   */
  readonly prepareMutatingHeaders?: MutatingHeaderTransform;
}

const EMPTY_PAYLOAD_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: string | Uint8Array, data: string): Uint8Array {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

export function formatAmzDate(date: Date = new Date()): string {
  const iso = date.toISOString();
  // 2026-12-20T22:15:30.123Z -> 20261220T221530Z
  return (
    iso.slice(0, 4) +
    iso.slice(5, 7) +
    iso.slice(8, 10) +
    "T" +
    iso.slice(11, 13) +
    iso.slice(14, 16) +
    iso.slice(17, 19) +
    "Z"
  );
}

/** RFC 3986 percent-encoding required by AWS SigV4. */
export function uriEncodeRfc3986(input: string, encodeSlash = true): string {
  const bytes = Buffer.from(input, "utf8");
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x2e || // .
      b === 0x5f || // _
      b === 0x7e; // ~
    if (isUnreserved || (!encodeSlash && b === 0x2f)) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

export function buildCanonicalQueryString(query?: Readonly<Record<string, string>>): string {
  if (!query) {
    return "";
  }
  const pairs: Array<readonly [string, string]> = [];
  for (const [k, v] of Object.entries(query)) {
    pairs.push([uriEncodeRfc3986(k, true), uriEncodeRfc3986(v, true)] as const);
  }
  pairs.sort(([ak, av], [bk, bv]) => {
    if (ak < bk) return -1;
    if (ak > bk) return 1;
    if (av < bv) return -1;
    if (av > bv) return 1;
    return 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

export function signS3Request(input: S3RequestSignInput): SignedS3Request {
  const method = input.method.toUpperCase();
  const amzDate = input.amzDate ?? formatAmzDate();
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash =
    input.payload === undefined ||
    (typeof input.payload === "string" ? input.payload.length === 0 : input.payload.byteLength === 0)
      ? EMPTY_PAYLOAD_SHA256
      : sha256Hex(input.payload);

  const normalizedPath = input.path.startsWith("/") ? input.path : `/${input.path}`;
  const canonicalUri = uriEncodeRfc3986(normalizedPath, false);
  const canonicalQuery = buildCanonicalQueryString(input.query);

  const rawHeaders: Record<string, string> = {
    host: input.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  if (input.contentType) {
    rawHeaders["content-type"] = input.contentType;
  }
  if (input.extraSignedHeaders) {
    for (const [k, v] of Object.entries(input.extraSignedHeaders)) {
      const lk = k.toLowerCase().trim();
      if (lk === "connection" || lk === "authorization") {
        continue;
      }
      rawHeaders[lk] = v.trim();
    }
  }

  const headerKeys = Object.keys(rawHeaders).sort();
  const canonicalHeaders =
    headerKeys.map((k) => `${k}:${rawHeaders[k]!.replace(/\s+/g, " ").trim()}`).join("\n") + "\n";
  const signedHeaders = headerKeys.join(";");

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${input.credentials.region}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${input.credentials.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, input.credentials.region);
  const kService = hmacSha256(kRegion, "s3");
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const headers: Record<string, string> = {
    ...rawHeaders,
    authorization: `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };

  const urlPathAndQuery = canonicalQuery.length > 0 ? `${canonicalUri}?${canonicalQuery}` : canonicalUri;
  return {
    urlPathAndQuery,
    canonicalRequest,
    stringToSign,
    headers,
  };
}

export function unescapeXml(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function extractXmlTag(xml: string, tagName: string): string | undefined {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`);
  const m = re.exec(xml);
  return m ? unescapeXml(m[1]!.trim()) : undefined;
}

export function stripEtagQuotes(raw?: string | null): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseS3ErrorXml(xml: string): S3ErrorParsed {
  if (!xml || !xml.includes("<Error")) {
    return {};
  }
  return {
    code: extractXmlTag(xml, "Code"),
    message: extractXmlTag(xml, "Message"),
  };
}

export function parseCreateMultipartUploadXml(xml: string): string | undefined {
  return extractXmlTag(xml, "UploadId");
}

export function parseCompleteMultipartUploadXml(xml: string): string | undefined {
  return stripEtagQuotes(extractXmlTag(xml, "ETag"));
}

export function parseListObjectsV2Xml(xml: string): ListObjectsV2Parsed {
  const items: ListedObject[] = [];
  const contentsRe = /<Contents>([\s\S]*?)<\/Contents>/g;
  let match: RegExpExecArray | null;
  while ((match = contentsRe.exec(xml)) !== null) {
    const block = match[1]!;
    const key = extractXmlTag(block, "Key");
    if (key === undefined) continue;
    const etag = stripEtagQuotes(extractXmlTag(block, "ETag")) ?? "";
    const sizeRaw = extractXmlTag(block, "Size");
    const size = sizeRaw !== undefined ? Number.parseInt(sizeRaw, 10) : 0;
    items.push({
      key,
      etag,
      size: Number.isFinite(size) ? size : 0,
    });
  }
  const isTruncatedRaw = extractXmlTag(xml, "IsTruncated");
  const isTruncated = isTruncatedRaw?.toLowerCase() === "true";
  const nextContinuationToken = extractXmlTag(xml, "NextContinuationToken");
  return {
    items,
    isTruncated,
    ...(nextContinuationToken ? { nextContinuationToken } : {}),
  };
}

export function buildCompleteMultipartUploadXml(parts: readonly MultipartCompletedPart[]): string {
  const sorted = [...parts].sort((a, b) => a.partNumber - b.partNumber);
  const partsXml = sorted
    .map((p) => {
      const cleanEtag = stripEtagQuotes(p.etag) ?? p.etag;
      return `<Part><PartNumber>${p.partNumber}</PartNumber><ETag>"${escapeXml(cleanEtag)}"</ETag></Part>`;
    })
    .join("");
  return `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`;
}

function defaultNoKeepAliveHeaders(
  headers: Readonly<Record<string, string>>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "connection") continue;
    out[k] = v;
  }
  out.connection = "close";
  return out;
}

export class GarageS3Client {
  private readonly credentials: S3Credentials;
  private readonly bucket: string;
  private readonly timeoutMs: number;
  private readonly prepareMutatingHeaders: MutatingHeaderTransform;

  constructor(config: S3ClientConfig) {
    this.credentials = config.credentials;
    this.bucket = config.bucket;
    this.timeoutMs = Math.max(500, config.timeoutMs ?? 4000);
    this.prepareMutatingHeaders = config.prepareMutatingHeaders ?? defaultNoKeepAliveHeaders;
  }

  private async send(
    endpoint: string,
    method: string,
    path: string,
    options: {
      query?: Readonly<Record<string, string>>;
      payload?: Uint8Array | string;
      contentType?: string;
      mutating: boolean;
      timeoutMs?: number;
    }
  ): Promise<Response> {
    const parsed = new URL(endpoint);
    const host = parsed.host;
    const signed = signS3Request({
      method,
      host,
      path,
      query: options.query,
      payload: options.payload,
      contentType: options.contentType,
      credentials: this.credentials,
    });

    const headers = options.mutating
      ? this.prepareMutatingHeaders(signed.headers)
      : { ...signed.headers };
    // Avoid sending duplicate Host header if runtime auto-populates it; fetch keeps explicit host safely in Bun.
    const url = `${parsed.protocol}//${host}${signed.urlPathAndQuery}`;
    const body: BodyInit | undefined =
      options.payload === undefined
        ? undefined
        : typeof options.payload === "string"
          ? options.payload
          : Buffer.from(options.payload);

    return fetch(url, {
      method,
      headers,
      body,
      signal: AbortSignal.timeout(options.timeoutMs ?? this.timeoutMs),
    });
  }

  async putObject(
    endpoint: string,
    key: string,
    payload: Uint8Array,
    timeoutMs?: number
  ): Promise<S3PutResult> {
    const resp = await this.send(endpoint, "PUT", `/${this.bucket}/${key}`, {
      payload,
      contentType: "application/octet-stream",
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok) {
      return {
        ok: true,
        status: resp.status,
        etag: stripEtagQuotes(resp.headers.get("etag")),
      };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async getObject(endpoint: string, key: string, timeoutMs?: number): Promise<S3GetResult> {
    const resp = await this.send(endpoint, "GET", `/${this.bucket}/${key}`, {
      mutating: false,
      timeoutMs,
    });
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (resp.ok) {
      const clHeader = resp.headers.get("content-length");
      const contentLength = clHeader !== null ? Number.parseInt(clHeader, 10) : buf.byteLength;
      return {
        ok: true,
        status: resp.status,
        body: buf,
        etag: stripEtagQuotes(resp.headers.get("etag")),
        contentLength: Number.isFinite(contentLength) ? contentLength : buf.byteLength,
      };
    }
    const errText = Buffer.from(buf).toString("utf8");
    const err = parseS3ErrorXml(errText);
    return {
      ok: false,
      status: resp.status,
      body: new Uint8Array(0),
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async headObject(endpoint: string, key: string, timeoutMs?: number): Promise<S3HeadResult> {
    const resp = await this.send(endpoint, "HEAD", `/${this.bucket}/${key}`, {
      mutating: false,
      timeoutMs,
    });
    await resp.body?.cancel().catch(() => {});
    if (resp.ok) {
      const clHeader = resp.headers.get("content-length");
      const contentLength = clHeader !== null ? Number.parseInt(clHeader, 10) : undefined;
      return {
        ok: true,
        status: resp.status,
        etag: stripEtagQuotes(resp.headers.get("etag")),
        contentLength: contentLength !== undefined && Number.isFinite(contentLength) ? contentLength : undefined,
      };
    }
    return {
      ok: false,
      status: resp.status,
      errorCode: resp.status === 404 ? "NoSuchKey" : undefined,
    };
  }

  async deleteObject(endpoint: string, key: string, timeoutMs?: number): Promise<S3DeleteResult> {
    const resp = await this.send(endpoint, "DELETE", `/${this.bucket}/${key}`, {
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok || resp.status === 204) {
      return { ok: true, status: resp.status };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async listObjectsV2(
    endpoint: string,
    options: { prefix?: string; maxKeys?: number; timeoutMs?: number } = {}
  ): Promise<S3ListResult> {
    const allItems: ListedObject[] = [];
    let continuationToken: string | undefined;
    let pages = 0;

    while (pages < 32) {
      pages += 1;
      const query: Record<string, string> = { "list-type": "2" };
      if (options.prefix) {
        query.prefix = options.prefix;
      }
      if (options.maxKeys !== undefined) {
        query["max-keys"] = String(options.maxKeys);
      }
      if (continuationToken) {
        query["continuation-token"] = continuationToken;
      }

      const resp = await this.send(endpoint, "GET", `/${this.bucket}`, {
        query,
        mutating: false,
        timeoutMs: options.timeoutMs,
      });
      const text = await resp.text();
      if (!resp.ok) {
        const err = parseS3ErrorXml(text);
        return {
          ok: false,
          status: resp.status,
          items: [],
          isTruncated: false,
          errorCode: err.code,
          errorMessage: err.message,
        };
      }
      const parsed = parseListObjectsV2Xml(text);
      allItems.push(...parsed.items);
      if (!parsed.isTruncated || !parsed.nextContinuationToken) {
        return {
          ok: true,
          status: resp.status,
          items: allItems,
          isTruncated: false,
        };
      }
      continuationToken = parsed.nextContinuationToken;
    }

    return {
      ok: true,
      status: 200,
      items: allItems,
      isTruncated: true,
    };
  }

  async createMultipartUpload(
    endpoint: string,
    key: string,
    timeoutMs?: number
  ): Promise<S3CreateMultipartResult> {
    const resp = await this.send(endpoint, "POST", `/${this.bucket}/${key}`, {
      query: { uploads: "" },
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok) {
      return {
        ok: true,
        status: resp.status,
        uploadId: parseCreateMultipartUploadXml(text),
      };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async uploadPart(
    endpoint: string,
    key: string,
    uploadId: string,
    partNumber: number,
    payload: Uint8Array,
    timeoutMs?: number
  ): Promise<S3UploadPartResult> {
    const resp = await this.send(endpoint, "PUT", `/${this.bucket}/${key}`, {
      query: {
        partNumber: String(partNumber),
        uploadId,
      },
      payload,
      contentType: "application/octet-stream",
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok) {
      return {
        ok: true,
        status: resp.status,
        etag: stripEtagQuotes(resp.headers.get("etag")),
      };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async completeMultipartUpload(
    endpoint: string,
    key: string,
    uploadId: string,
    parts: readonly MultipartCompletedPart[],
    timeoutMs?: number
  ): Promise<S3CompleteMultipartResult> {
    const xmlBody = buildCompleteMultipartUploadXml(parts);
    const resp = await this.send(endpoint, "POST", `/${this.bucket}/${key}`, {
      query: { uploadId },
      payload: xmlBody,
      contentType: "application/xml",
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok) {
      return {
        ok: true,
        status: resp.status,
        etag: parseCompleteMultipartUploadXml(text) ?? stripEtagQuotes(resp.headers.get("etag")),
      };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }

  async abortMultipartUpload(
    endpoint: string,
    key: string,
    uploadId: string,
    timeoutMs?: number
  ): Promise<S3AbortMultipartResult> {
    const resp = await this.send(endpoint, "DELETE", `/${this.bucket}/${key}`, {
      query: { uploadId },
      mutating: true,
      timeoutMs,
    });
    const text = await resp.text();
    if (resp.ok || resp.status === 204) {
      return { ok: true, status: resp.status };
    }
    const err = parseS3ErrorXml(text);
    return {
      ok: false,
      status: resp.status,
      errorCode: err.code,
      errorMessage: err.message,
    };
  }
}
