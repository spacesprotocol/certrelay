/**
 * Abstraction over libveritas implementations.
 *
 * Two adapters are provided:
 *   - `wasmProvider()`   for `@spacesprotocol/libveritas` (browser/Node WASM)
 *   - `reactNativeProvider()` for `@spacesprotocol/react-native-libveritas`
 */

/** A verified zone returned from resolution. */
export interface FabricZone {
  keyname: string;
  /**
   * The keyname's numeric identity (`num1…`, bech32m) — the hash of its
   * **genesis** script pubkey, computed during verification. Stable across key
   * rotations/transfers, so never re-derive it from the current controlling
   * key. `null` for spaces (which have no num). Read this; don't recompute it.
   */
  numId: string | null;
  toBytes(): Uint8Array;
  /** Returns the zone data as a parsed JS object. */
  toJson(): any;
}

export interface VerifiedMessageHandle {
  zones(): FabricZone[];
  certificates(): Uint8Array[];
}

export interface QueryContextHandle {
  addRequest(handle: string): void;
  addZone(zoneBytes: Uint8Array): void;
}

export interface AnchorsHandle {
  computeAnchorSetHash(): Uint8Array;
  computeTrustSet(): { id: Uint8Array; roots: Uint8Array[] };
}

export interface VeritasHandle {
  newestAnchor(): number;
  computeTrustSet(): { id: Uint8Array; roots: Uint8Array[] };
  verifyWithOptions(
    ctx: QueryContextHandle,
    msg: Uint8Array,
    options: number,
  ): VerifiedMessageHandle;
}

export interface LookupHandle {
  start(): string[];
  advance(zones: FabricZone[]): string[];
  expandZones(zones: FabricZone[]): FabricZone[];
}

export interface UnsignedRecordSet {
  handle(): string;
  canonical(): string;
  flags(): number;
  setFlags(flags: number): void;
  signingId(): Uint8Array;
  packSig(sig: Uint8Array): Uint8Array;
}

export interface BuiltMessage {
  message: { toBytes(): Uint8Array; setRecords(canonical: string, records: Uint8Array): void };
  unsigned: UnsignedRecordSet[];
}

export interface MessageBuilderHandle {
  addKeyname(chainBytes: Uint8Array, recordsBytes: Uint8Array): void;
  chainProofRequest(): any;
  build(chainProof: Uint8Array): BuiltMessage;
}

export interface VeritasProvider {
  createAnchors(entriesJson: any): AnchorsHandle;
  createVeritas(anchors: AnchorsHandle): VeritasHandle;
  createQueryContext(): QueryContextHandle;
  createLookup(names: string[]): LookupHandle;
  createCertificateChain(subject: string, certBytesList: Uint8Array[]): Uint8Array;
  createMessageBuilder(): MessageBuilderHandle;
  /**
   * Verify a Spaces signed message (`sha256(prefix || msg)` + BIP-340 Schnorr)
   * against an x-only pubkey. Returns `true` iff the signature is valid. Used
   * to verify a relay's `X-Anchor-Sig`.
   */
  verifySpacesMessage(msg: Uint8Array, signature: Uint8Array, pubkey: Uint8Array): boolean;
}

// ── Symbol for accessing the underlying native object ──

const RAW: unique symbol = Symbol("raw");

export interface RawCarrier {
  [RAW]: any;
}

function getRaw(handle: QueryContextHandle): any {
  return (handle as unknown as RawCarrier)[RAW];
}

// ── WASM adapter (@spacesprotocol/libveritas) ──

export interface WasmLibveritas {
  Anchors: new (json: string) => any;
  Veritas: new (anchors: any) => any;
  QueryContext: new () => any;
  Message: new (bytes: Uint8Array) => any;
  Lookup: new (names: string[]) => any;
  MessageBuilder: new () => any;
  zoneToBytes(zone: any): Uint8Array;
  createCertificateChain(subject: string, certBytesList: Uint8Array[]): Uint8Array;
  verifySpacesMessage(msg: Uint8Array, signature: Uint8Array, pubkey: Uint8Array): void;
}

/**
 * Create a provider backed by `@spacesprotocol/libveritas` (WASM).
 *
 * ```ts
 * import * as libveritas from '@spacesprotocol/libveritas';
 * const provider = wasmProvider(libveritas);
 * const fabric = new Fabric({ provider });
 * ```
 */
export function wasmProvider(lib: WasmLibveritas): VeritasProvider {
  return {
    createAnchors(entriesJson) {
      const anchors = new lib.Anchors(JSON.stringify(entriesJson));
      return {
        [RAW]: anchors,
        computeAnchorSetHash: () => anchors.computeAnchorSetHash(),
        computeTrustSet: () => anchors.computeTrustSet(),
      } as unknown as AnchorsHandle;
    },
    createVeritas(anchorsHandle) {
      const anchors = (anchorsHandle as unknown as RawCarrier)[RAW];
      const v = new lib.Veritas(anchors);
      return {
        newestAnchor: () => v.newestAnchor(),
        computeTrustSet: () => v.computeTrustSet(),
        verifyWithOptions(ctx, msg, options) {
          const vm = v.verifyWithOptions(getRaw(ctx), new lib.Message(msg), options);
          return {
            zones: () =>
              vm.zones().map(
                (z: any) => ({
                  get keyname() { return z.keyname; },
                  set keyname(v: string) { z.keyname = v; },
                  get numId(): string | null { return (this as unknown as FabricZone).toJson()?.num_id ?? null; },
                  [RAW]: z,
                  toBytes: () => lib.zoneToBytes(z),
                  toJson: () => z,
                }) as unknown as FabricZone,
              ),
            certificates: () => {
              const certs: any[] = vm.certificates();
              return certs.map((c: any) => new Uint8Array(c));
            },
          };
        },
      };
    },
    createQueryContext() {
      const ctx = new lib.QueryContext();
      return {
        [RAW]: ctx,
        addRequest: (h: string) => ctx.addRequest(h),
        addZone: (bytes: Uint8Array) => ctx.addZone(bytes),
      } as QueryContextHandle;
    },
    createLookup(names) {
      const lookup = new lib.Lookup(names);
      return {
        start: () => lookup.start(),
        advance(zones) {
          const rawZones = zones.map((z) => (z as unknown as RawCarrier)[RAW]);
          return lookup.advance(rawZones);
        },
        expandZones(zones) {
          const rawZones = zones.map((z) => (z as unknown as RawCarrier)[RAW]);
          const expanded = lookup.expandZones(rawZones);
          return expanded.map(
            (z: any) => ({
              get keyname() { return z.keyname; },
              set keyname(v: string) { z.keyname = v; },
              get numId(): string | null { return (this as unknown as FabricZone).toJson()?.num_id ?? null; },
              [RAW]: z,
              toBytes: () => lib.zoneToBytes(z),
              toJson: () => z,
            }) as unknown as FabricZone,
          );
        },
      };
    },
    createCertificateChain(subject, certBytesList) {
      return lib.createCertificateChain(subject, certBytesList);
    },
    verifySpacesMessage(msg, signature, pubkey) {
      // The binding throws on an invalid signature and returns void on success.
      try {
        lib.verifySpacesMessage(msg, signature, pubkey);
        return true;
      } catch {
        return false;
      }
    },
    createMessageBuilder() {
      const builder = new lib.MessageBuilder();
      return {
        addKeyname(chainBytes: Uint8Array, recordsBytes: Uint8Array) {
          builder.addKeyname(chainBytes, recordsBytes);
        },
        chainProofRequest() {
          return builder.chainProofRequest();
        },
        build(chainProof: Uint8Array): BuiltMessage {
          const result = builder.build(chainProof);
          return {
            message: result.message,
            unsigned: result.unsigned,
          };
        },
      };
    },
  };
}

// ── React Native adapter (@spacesprotocol/react-native-libveritas) ──

export interface ReactNativeLibveritas {
  Veritas: new (anchors: any) => any;
  Anchors: { fromJson(json: string): any };
  QueryContext: new () => any;
  Message: new (bytes: ArrayBuffer) => any;
  Lookup: new (names: string[]) => any;
  MessageBuilder: new () => any;
  zoneToBytes(zone: any): ArrayBuffer;
  zoneToJson(zone: any): string;
  createCertificateChain(subject: string, certBytesList: ArrayBuffer[]): ArrayBuffer;
  verifySpacesMessage(msg: ArrayBuffer, signature: ArrayBuffer, pubkey: ArrayBuffer): void;
}

/**
 * Create a provider backed by `@spacesprotocol/react-native-libveritas`.
 *
 * ```ts
 * import { Veritas, VeritasAnchors, VeritasQueryContext } from '@spacesprotocol/react-native-libveritas';
 * const provider = reactNativeProvider({ Veritas, VeritasAnchors, VeritasQueryContext });
 * const fabric = new Fabric({ provider });
 * ```
 */
export function reactNativeProvider(
  lib: ReactNativeLibveritas,
): VeritasProvider {
  return {
    createAnchors(entriesJson) {
      const anchors = lib.Anchors.fromJson(JSON.stringify(entriesJson));
      return {
        [RAW]: anchors,
        computeAnchorSetHash: () => new Uint8Array(anchors.computeAnchorSetHash()),
        computeTrustSet: () => {
          const result = anchors.computeTrustSet();
          return {
            id: new Uint8Array(result.id),
            roots: result.roots.map((r: ArrayBuffer) => new Uint8Array(r)),
          };
        },
      } as unknown as AnchorsHandle;
    },
    createVeritas(anchorsHandle) {
      const anchors = (anchorsHandle as unknown as RawCarrier)[RAW];
      const v = new lib.Veritas(anchors);
      return {
        newestAnchor: () => v.newestAnchor(),
        computeTrustSet: () => {
          const result = v.computeTrustSet();
          return {
            id: new Uint8Array(result.id),
            roots: result.roots.map((r: ArrayBuffer) => new Uint8Array(r)),
          };
        },
        verifyWithOptions(ctx, msg, options) {
          const msgBuf = msg.buffer.slice(
            msg.byteOffset,
            msg.byteOffset + msg.byteLength,
          );
          const vm = v.verifyWithOptions(getRaw(ctx), new lib.Message(msgBuf as ArrayBuffer), options);
          return {
            zones: () =>
              vm.zones().map(
                (z: any) => ({
                  get keyname() { return z.keyname; },
                  set keyname(v: string) { z.keyname = v; },
                  get numId(): string | null { return (this as unknown as FabricZone).toJson()?.num_id ?? null; },
                  [RAW]: z,
                  toBytes: () => new Uint8Array(lib.zoneToBytes(z)),
                  toJson: () => {
                    const json = lib.zoneToJson(z);
                    return typeof json === "string" ? JSON.parse(json) : json;
                  },
                }) as unknown as FabricZone,
              ),
            certificates: () =>
              vm.certificates().map((c: any) => new Uint8Array(c)),
          };
        },
      };
    },
    createQueryContext() {
      const ctx = new lib.QueryContext();
      return {
        [RAW]: ctx,
        addRequest: (h: string) => ctx.addRequest(h),
        addZone: (bytes: Uint8Array) => {
          const buf = bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength,
          );
          ctx.addZone(buf);
        },
      } as QueryContextHandle;
    },
    createLookup(names) {
      const lookup = new lib.Lookup(names);
      return {
        start: () => lookup.start(),
        advance(zones) {
          const rawZones = zones.map((z) => (z as unknown as RawCarrier)[RAW]);
          return lookup.advance(rawZones);
        },
        expandZones(zones) {
          const rawZones = zones.map((z) => (z as unknown as RawCarrier)[RAW]);
          const expanded = lookup.expandZones(rawZones);
          return expanded.map(
            (z: any) => ({
              get keyname() { return z.keyname; },
              set keyname(v: string) { z.keyname = v; },
              get numId(): string | null { return (this as unknown as FabricZone).toJson()?.num_id ?? null; },
              [RAW]: z,
              toBytes: () => new Uint8Array(lib.zoneToBytes(z)),
              toJson: () => {
                const json = lib.zoneToJson(z);
                return typeof json === "string" ? JSON.parse(json) : json;
              },
            }) as unknown as FabricZone,
          );
        },
      };
    },
    createCertificateChain(subject, certBytesList) {
      const buffers = certBytesList.map((b) => {
        const buf = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
        return buf as ArrayBuffer;
      });
      return new Uint8Array(lib.createCertificateChain(subject, buffers));
    },
    verifySpacesMessage(msg, signature, pubkey) {
      const toBuf = (b: Uint8Array) =>
        b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
      // The binding throws on an invalid signature and returns void on success.
      try {
        lib.verifySpacesMessage(toBuf(msg), toBuf(signature), toBuf(pubkey));
        return true;
      } catch {
        return false;
      }
    },
    createMessageBuilder() {
      const builder = new lib.MessageBuilder();
      return {
        addKeyname(chainBytes: Uint8Array, recordsBytes: Uint8Array) {
          const chainBuf = chainBytes.buffer.slice(
            chainBytes.byteOffset,
            chainBytes.byteOffset + chainBytes.byteLength,
          ) as ArrayBuffer;
          const recordsBuf = recordsBytes.buffer.slice(
            recordsBytes.byteOffset,
            recordsBytes.byteOffset + recordsBytes.byteLength,
          ) as ArrayBuffer;
          builder.addKeyname(chainBuf, recordsBuf);
        },
        chainProofRequest() {
          return builder.chainProofRequest();
        },
        build(chainProof: Uint8Array): BuiltMessage {
          const proofBuf = chainProof.buffer.slice(
            chainProof.byteOffset,
            chainProof.byteOffset + chainProof.byteLength,
          ) as ArrayBuffer;
          const result = builder.build(proofBuf);
          return {
            message: {
              toBytes: () => new Uint8Array(result.message.toBytes()),
              setRecords: (canonical: string, records: Uint8Array) => {
                const recBuf = records.buffer.slice(records.byteOffset, records.byteOffset + records.byteLength) as ArrayBuffer;
                result.message.setRecords(canonical, recBuf);
              },
            },
            unsigned: result.unsigned.map((u: any) => ({
              keyname: () => u.keyname(),
              canonical: () => u.canonical(),
              flags: () => u.flags(),
              setFlags: (f: number) => u.setFlags(f),
              signingId: () => new Uint8Array(u.signingId()),
              packSig: (sig: Uint8Array) => {
                const sigBuf = sig.buffer.slice(sig.byteOffset, sig.byteOffset + sig.byteLength) as ArrayBuffer;
                return new Uint8Array(u.packSig(sigBuf));
              },
            })),
          };
        },
      };
    },
  };
}
