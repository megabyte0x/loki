import { createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { isLokiSignerUrl } from "./lokisigner-url.ts";
import { admitClient, admitResume, checkSignups, logRefusal, maxMembers } from "./admission-limits.ts";
import { freeSlot, registrationSlot } from "./member-admission.ts";
import { registrationLock, type RegistrationPool } from "./registration-lock.ts";
import { newRelayChallenge, verifyRelayProof } from "./relay-registration.ts";

export type Member = { slot: number; signing_pubkey: string; relay_pubkey: string; advertise_url: string; lokisigner_url?: string };
type Enrollment = Omit<Member, "slot"> & { slot?: number; device_pubkey: string; authorization: string };
type Challenge = { challenge: string; origin: string; enrollment?: Enrollment; pairing_slot?: number; expires: number; generation?: number; relay?: ReturnType<typeof newRelayChallenge> };
type Device = { slot: number; signing_pubkey: string; device_pubkey: string; generation: number; retired: string[] };
type Registry = { version: 1; access: Member[]; devices: Device[]; challenges: Challenge[]; signups: number[]; retired: string[]; replacement_key?: string };
const CHALLENGE_TTL = 120_000;
// Reservations and pending enrollments held by identities the coordinator does not know yet.
// Registered members are not counted: each holds at most one pending registration.
const MAX_PENDING_SLOTS = 8;
const MAX_PENDING_ENROLLMENTS = 32;
// The unfiltered directory listing is served in pages of this many members.
export const MEMBER_PAGE = 100;
const publicFields = ["slot", "signing_pubkey", "relay_pubkey", "advertise_url", "lokisigner_url"];
const enrollmentFields = [...publicFields, "device_pubkey", "authorization"];

function registryPath(): string {
  return process.env.LOKI_REGISTRY ?? join(process.cwd(), ".access.json");
}

function read(file: string, fallback: unknown): unknown {
  try { return JSON.parse(readFileSync(file, "utf8")); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return fallback;
    throw error;
  }
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("expected an object");
  return value as Record<string, unknown>;
}
function fields(value: Record<string, unknown>, allowed: string[]) {
  if (Object.keys(value).some((key) => !allowed.includes(key))) throw new Error("unexpected registration field");
}
function hex(value: unknown, length: number): string {
  if (typeof value !== "string" || !new RegExp(`^[0-9a-f]{${length * 2}}$`).test(value)) throw new Error("invalid public key or proof");
  return value;
}
function slot(value: unknown): number {
  if (!Number.isSafeInteger(value) || Number(value) < 1 || Number(value) > 0xffffffff) throw new Error("invalid slot");
  return Number(value);
}
function publicOrigin(value: unknown): string {
  if (typeof value !== "string") throw new Error("missing public origin");
  const url = new URL(value);
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.origin !== value || url.username || url.password || (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))) {
    throw new Error("expected an HTTPS origin (HTTP is local development only)");
  }
  return value;
}
function optionalOrigin(value: unknown): string {
  return value === undefined || value === "" ? "" : publicOrigin(value);
}
function lokiSignerField(value: unknown): { lokisigner_url?: string } {
  if (value === undefined) return {};
  if (!isLokiSignerUrl(value)) throw new Error("invalid LokiSigner loopback endpoint");
  return { lokisigner_url: value };
}
function publicMember(raw: unknown): Member {
  const m = object(raw);
  fields(m, publicFields);
  return { slot: slot(m.slot), signing_pubkey: hex(m.signing_pubkey, 32), relay_pubkey: hex(m.relay_pubkey, 32), advertise_url: optionalOrigin(m.advertise_url), ...lokiSignerField(m.lokisigner_url) };
}

function publicRoster(data: Record<string, unknown>): Member[] {
  if (!Array.isArray(data.access)) throw new Error("invalid public roster");
  return data.access.map(publicMember).sort((a, b) => a.slot - b.slot);
}

export function slots(): Member[] {
  return peekRegistry(Date.now()).access;
}

// The operator's view of the directory in slot order, one bounded page at a time. It sorts here rather than
// trusting the roster's order, so a page never skips a slot below its cursor.
export function memberPage(roster: Member[], after: number): { slots: Member[]; next?: number } {
  const rest = roster.filter((m) => m.slot > after).sort((a, b) => a.slot - b.slot);
  const page = rest.slice(0, MEMBER_PAGE);
  return rest.length > page.length ? { slots: page, next: page[page.length - 1].slot } : { slots: page };
}

/** GET /api/members: a member's own row by key, whether a slot is taken, or the full roster for the operator's token. */
export function rosterQuery(params: URLSearchParams, authorization: string | null, roster: () => Member[], token = process.env.LOKI_ROSTER_TOKEN): { status: number; body: unknown } {
  const signing = params.get("signing_pubkey"), wanted = params.get("slot");
  if (signing !== null && wanted !== null) return { status: 400, body: { error: "use signing_pubkey or slot, not both" } };
  if (signing !== null) {
    if (!/^[0-9a-f]{64}$/.test(signing)) return { status: 400, body: { error: "invalid signing key" } };
    const rows = roster().filter((member) => member.signing_pubkey === signing);
    if (rows.length > 1) throw new Error("duplicate registration identity");
    return { status: 200, body: { slots: rows } };
  }
  if (wanted !== null) {
    let slot: number;
    try { slot = registrationSlot(/^[0-9]{1,10}$/.test(wanted) ? Number(wanted) : NaN); }
    catch { return { status: 400, body: { error: "invalid slot" } }; }
    return { status: 200, body: { slots: roster().some((member) => member.slot === slot) ? [{ slot }] : [] } };
  }
  const mac = (value: string) => createHmac("sha256", "loki-roster-token").update(value).digest();
  const operator = !!token && authorization !== null && timingSafeEqual(mac(authorization), mac(`Bearer ${token}`));
  if (!operator) return { status: 200, body: { slots: [] } };
  const after = params.get("after") ?? "0";
  if (!/^(0|[1-9][0-9]{0,9})$/.test(after) || Number(after) > 0xffffffff) return { status: 400, body: { error: "invalid cursor" } };
  return { status: 200, body: memberPage(roster(), Number(after)) };
}

function checkRegistryFields(data: Record<string, unknown>) {
  fields(data, data.version === 1 ? ["version", "access", "devices", "challenges", "signups", "retired", "replacement_key"] : ["access"]);
}

function loadRegistry(file: string): Registry {
  const data = object(read(file, { access: [] }));
  checkRegistryFields(data);
  const access = publicRoster(data);
  const legacy = data.version === undefined;
  const bindings = legacy ? read(`${file}.devices`, []) : data.devices;
  const challenges = legacy ? [] : data.challenges;
  if (!Array.isArray(bindings) || !Array.isArray(challenges)) throw new Error("invalid registration store");
  const devices = bindings.map((raw): Device => {
    const d = object(raw);
    fields(d, legacy ? ["slot", "signing_pubkey", "device_pubkey"] : ["slot", "signing_pubkey", "device_pubkey", "generation", "retired"]);
    const generation = legacy ? 1 : d.generation;
    const retired = legacy ? [] : d.retired;
    if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 1 || !Array.isArray(retired)) {
      throw new Error("invalid device binding generation");
    }
    return { slot: slot(d.slot), signing_pubkey: hex(d.signing_pubkey, 32), device_pubkey: hex(d.device_pubkey, 65), generation, retired: retired.map((key) => hex(key, 65)) };
  });
  const retired = data.retired === undefined ? [] : data.retired;
  if (!Array.isArray(retired)) throw new Error("invalid retired identities");
  const signups = data.signups === undefined ? [] : data.signups;
  if (!Array.isArray(signups) || signups.some((at) => typeof at !== "number" || !Number.isSafeInteger(at))) throw new Error("invalid sign-up history");
  return { version: 1, access, devices, challenges, signups, retired: retired.map((key) => hex(key, 32)),
    replacement_key: data.replacement_key === undefined ? undefined : hex(data.replacement_key, 32) };
}
export function memberById(id: number): Member | null {
  return slots().find((m) => m.slot === id) ?? null;
}

function write(file: string, value: unknown) {
  const temp = `${file}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    writeFileSync(temp, JSON.stringify(value), { mode: 0o600, flag: "wx", flush: true });
    renameSync(temp, file);
    const dir = openSync(dirname(file), "r");
    try { fsyncSync(dir); } finally { closeSync(dir); }
  } finally { rmSync(temp, { force: true }); }
}

function liveChallenges(state: Registry, now: number) {
  state.challenges = state.challenges.filter((c) => c.expires > now && (c.enrollment ? !!c.relay : c.pairing_slot !== undefined));
}

const cache = globalThis as typeof globalThis & { lokiRegistrySnapshot?: { key: string; state: Registry } };

function fileKey(file: string): string {
  const stamp = (path: string) => {
    try {
      const s = statSync(path, { bigint: true });
      return `${s.ino}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return "-";
      throw error;
    }
  };
  return `${file}\0${stamp(file)}\0${stamp(`${file}.devices`)}`;
}

function peekRegistry(now: number): Registry {
  const file = registryPath();
  const key = fileKey(file);
  let snapshot = cache.lokiRegistrySnapshot;
  if (snapshot?.key !== key) {
    snapshot = cache.lokiRegistrySnapshot = { key, state: loadRegistry(file) };
  }
  const live = { ...snapshot.state };
  liveChallenges(live, now);
  return live;
}

async function changeRegistry<T>(pool: RegistrationPool, change: (state: Registry, now: number) => T | Error): Promise<T> {
  const file = registryPath();
  const unlock = await registrationLock(file, pool);
  try {
    const state = loadRegistry(file);
    const before = JSON.stringify(state);
    const now = Date.now();
    liveChallenges(state, now);
    const result = change(state, now);
    state.access.sort((a, b) => a.slot - b.slot);
    if (JSON.stringify(state) !== before) {
      write(file, state);
      cache.lokiRegistrySnapshot = { key: fileKey(file), state: structuredClone(state) };
    }
    if (result instanceof Error) throw result;
    return result;
  } finally { unlock(); }
}

function identityKey(signing_pubkey: string) {
  return createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(signing_pubkey, "hex")]), format: "der", type: "spki" });
}

function enrollment(raw: unknown): Enrollment {
  const e = object(raw);
  fields(e, enrollmentFields);
  const signing_pubkey = hex(e.signing_pubkey, 32);
  const relay_pubkey = hex(e.relay_pubkey, 32);
  if (relay_pubkey === "00".repeat(32)) throw new Error("invalid relay key");
  const device_pubkey = hex(e.device_pubkey, 65);
  deviceKey(device_pubkey);
  const authorization = hex(e.authorization, 64);
  const identity = identityKey(signing_pubkey);
  if (!verify(null, Buffer.from(device_pubkey, "hex"), identity, Buffer.from(authorization, "hex"))) throw new Error("device authorization does not verify");
  return { ...(e.slot === undefined ? {} : { slot: registrationSlot(e.slot) }), signing_pubkey, relay_pubkey, advertise_url: optionalOrigin(e.advertise_url), ...lokiSignerField(e.lokisigner_url), device_pubkey, authorization };
}
function deviceKey(key: string) {
  if (!key.startsWith("04")) throw new Error("expected uncompressed P-256 key");
  return createPublicKey({ key: Buffer.concat([Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"), Buffer.from(key, "hex")]), format: "der", type: "spki" });
}
function checkDevice(e: Enrollment, bindings: Device[]): Device | undefined {
  for (const d of bindings) {
    if ((d.device_pubkey === e.device_pubkey || d.retired.includes(e.device_pubkey)) && d.signing_pubkey !== e.signing_pubkey) throw new Error("registered device cannot change identity");
    if (d.signing_pubkey === e.signing_pubkey && e.slot !== undefined && d.slot !== e.slot) throw new Error("registered identity cannot change slot");
  }
  return bindings.find((d) => d.signing_pubkey === e.signing_pubkey);
}

function occupied(state: Registry, signing?: string): Set<number> {
  return new Set([
    ...state.access.map((m) => m.slot),
    ...state.devices.filter((d) => d.signing_pubkey !== signing && !state.retired.includes(d.signing_pubkey)).map((d) => d.slot),
    ...state.challenges.flatMap((c) => c.pairing_slot === undefined ? [] : [c.pairing_slot]),
  ]);
}

function checkPendingSlots(state: Registry) {
  const held = new Set(state.challenges.flatMap((c) => c.pairing_slot === undefined ? [] : [c.pairing_slot]));
  if (held.size >= MAX_PENDING_SLOTS) {
    logRefusal("pending slots");
    throw new Error("too many pending registrations");
  }
}

function existingMember(e: Enrollment, state: Registry): Member | undefined {
  if (state.retired.includes(e.signing_pubkey)) throw new Error("registration identity retired");
  const existing = state.access.find((m) => m.signing_pubkey === e.signing_pubkey);
  if (existing && ((e.slot !== undefined && e.slot !== existing.slot) || existing.relay_pubkey !== e.relay_pubkey)) {
    throw new Error("registered identity cannot change slot or relay key");
  }
  return existing;
}

export async function retireMember(signing: string): Promise<void> {
  hex(signing, 32);
  await changeRegistry("member", (state) => {
    if (state.retired.includes(signing)) return;
    if (!state.access.some((m) => m.signing_pubkey === signing) && !state.devices.some((d) => d.signing_pubkey === signing)) throw new Error("unknown member identity");
    state.retired.push(signing);
    state.access = state.access.filter((m) => m.signing_pubkey !== signing);
    state.challenges = state.challenges.filter((c) => c.enrollment?.signing_pubkey !== signing);
  });
}
export function registrationMessage(e: Enrollment, origin: string, challenge: string): Buffer {
  const local = e.lokisigner_url === undefined ? [] : [e.lokisigner_url];
  return Buffer.from([local.length ? "loki-member-registration-v2" : "loki-member-registration-v1", origin, e.slot ?? 0, e.signing_pubkey, e.relay_pubkey, e.advertise_url, ...local, e.device_pubkey, challenge].join("\n"));
}

function replacementGeneration(e: Enrollment, state: Registry, previous: Device | undefined): number | undefined {
  if (previous?.device_pubkey === e.device_pubkey) return undefined;
  if (!previous && !state.access.some((m) => m.signing_pubkey === e.signing_pubkey)) return undefined;
  const next = (previous?.generation ?? 0) + 1;
  if (!Number.isSafeInteger(next)) throw new Error("registration generation exhausted");
  return next;
}

function replacementMessage(e: Enrollment, origin: string, challenge: string, generation: number): Buffer {
  return Buffer.from(["loki-member-device-replacement-v1", origin, e.signing_pubkey, e.device_pubkey, generation, challenge].join("\n"));
}

function replacementTag(key: string, prefix: Buffer, e: Enrollment, origin: string, generation: number) {
  return createHmac("sha256", Buffer.from(key, "hex")).update("replacement/v1\0").update(prefix)
    .update(JSON.stringify([origin, generation, e])).digest().subarray(0, 16);
}

function replacementChallengeValid(key: string, challenge: string, e: Enrollment, origin: string, generation: number, now: number) {
  const wire = Buffer.from(challenge, "hex");
  const timestamp = wire.readBigUInt64BE();
  return timestamp <= BigInt(now) && timestamp > BigInt(now - CHALLENGE_TTL)
    && timingSafeEqual(wire.subarray(16), replacementTag(key, wire.subarray(0, 16), e, origin, generation));
}

// The optional operator cap (LOKI_MAX_MEMBERS). New identities can't push the directory,
// counting the slots their reservations hold, past it; registered members are unaffected.
function checkCapacity(state: Registry, reserving: boolean) {
  const cap = maxMembers();
  if (cap === undefined) return;
  const held = reserving ? new Set(state.challenges.flatMap((c) => c.pairing_slot === undefined ? [] : [c.pairing_slot])).size : 0;
  if (state.access.length + held >= cap) {
    logRefusal("member cap");
    throw new Error("no free slot");
  }
}

function checkNewcomer(state: Registry, now: number, desired: number | undefined, signing?: string) {
  checkCapacity(state, true);
  checkPendingSlots(state);
  checkSignups(state.signups, now);
  freeSlot(occupied(state, signing), desired);
}

function replacementRelay(key: string, challenge: string) {
  const seed = createHmac("sha256", Buffer.from(key, "hex")).update("replacement-relay/v1\0").update(challenge).digest();
  try { return newRelayChallenge(seed); } finally { seed.fill(0); }
}

export async function issuePairingChallenge(raw: unknown, origin: string, client?: string) {
  const body = object(raw);
  fields(body, ["slot"]);
  publicOrigin(origin);
  const requested = body.slot === undefined ? undefined : registrationSlot(body.slot);
  if (client !== undefined) admitClient(client);
  checkNewcomer(peekRegistry(Date.now()), Date.now(), requested);
  return changeRegistry("newcomer", (state, now) => {
    checkCapacity(state, true);
    checkPendingSlots(state);
    state.signups = checkSignups(state.signups, now);
    const id = freeSlot(occupied(state), requested);
    const expires = now + CHALLENGE_TTL;
    const challenge = randomBytes(32).toString("hex");
    state.challenges.push({ challenge, origin, pairing_slot: id, expires });
    const query = new URLSearchParams({ origin, slot: String(id), challenge });
    return { slot: id, challenge, expires, url: `loki://pair?${query}` };
  });
}

export async function issueRegistrationChallenge(raw: unknown, origin: string, client?: string) {
  const { pairing_challenge, ...identity } = object(raw);
  const e = enrollment(identity);
  publicOrigin(origin);
  const nonce = pairing_challenge === undefined ? undefined : hex(pairing_challenge, 32);
  const seen = peekRegistry(Date.now());
  if (seen.retired.includes(e.signing_pubkey)) throw new Error("registration identity retired");
  const registered = seen.access.some((m) => m.signing_pubkey === e.signing_pubkey) || seen.devices.some((d) => d.signing_pubkey === e.signing_pubkey);
  const pending = seen.challenges.find((c) => c.enrollment?.signing_pubkey === e.signing_pubkey);
  const resuming = pending !== undefined;
  if (nonce === undefined && pending) {
    const generation = seen.devices.find((d) => d.signing_pubkey === e.signing_pubkey)?.generation ?? 0;
    if (pending.relay && pending.origin === origin && pending.generation === generation && JSON.stringify(pending.enrollment) === JSON.stringify(e)) {
      return { challenge: pending.challenge, relay_challenge_pubkey: pending.relay.publicKey };
    }
    admitResume(e.signing_pubkey);
  }
  let charged = false;
  if (nonce !== undefined) {
    if (!seen.challenges.some((c) => c.challenge === nonce && !c.enrollment)) throw new Error("unknown, expired or changed pairing challenge");
  } else if (!registered && !resuming) {
    if (client !== undefined) admitClient(client);
    charged = true;
    checkNewcomer(seen, Date.now(), e.slot, e.signing_pubkey);
  }
  const pool: RegistrationPool = nonce === undefined && registered ? "member" : "newcomer";
  return changeRegistry(pool, (state, now) => {
    let claimed: Challenge | undefined;
    if (nonce !== undefined) {
      claimed = state.challenges.find((c) => c.challenge === nonce && !c.enrollment);
      if (!claimed) throw new Error("unknown, expired or changed pairing challenge");
      state.challenges = state.challenges.filter((c) => c !== claimed);
      if (claimed.origin !== origin || claimed.pairing_slot !== e.slot) return new Error("unknown, expired or changed pairing challenge");
    }
    try {
      const existing = existingMember(e, state);
      const previous = checkDevice(e, state.devices);
      const generation = replacementGeneration(e, state, previous);
      const boundGeneration = previous?.generation ?? 0;
      const challenges = state.challenges;
      if (generation !== undefined) {
        if (claimed) return new Error("device replacement does not use a pairing reservation");
        const key = state.replacement_key ??= randomBytes(32).toString("hex");
        const prefix = randomBytes(16);
        prefix.writeBigUInt64BE(BigInt(now));
        const challenge = Buffer.concat([prefix, replacementTag(key, prefix, e, origin, generation)]).toString("hex");
        return { challenge, relay_challenge_pubkey: replacementRelay(key, challenge).publicKey, replacement_generation: generation };
      }
      state.challenges = challenges.filter((c) => !c.enrollment ||
        replacementGeneration(c.enrollment, state, state.devices.find((d) => d.signing_pubkey === c.enrollment!.signing_pubkey)) === undefined);
      const pending = state.challenges.find((c) => c.enrollment?.signing_pubkey === e.signing_pubkey);
      if (pending) {
        const old = pending.enrollment!;
        const same = JSON.stringify(old) === JSON.stringify(e);
        const moved = old.lokisigner_url !== undefined && e.lokisigner_url !== undefined && old.slot === e.slot
          && old.device_pubkey === e.device_pubkey && old.relay_pubkey === e.relay_pubkey;
        if (claimed || pending.origin !== origin || pending.generation !== boundGeneration || (!same && !moved)) throw new Error("identity already has a pending registration");
        pending.enrollment = e;
        return { challenge: pending.challenge, relay_challenge_pubkey: pending.relay!.publicKey };
      }
      const known = new Set([...state.access.map((m) => m.signing_pubkey), ...state.devices.map((d) => d.signing_pubkey)]);
      if (!known.has(e.signing_pubkey)
        && state.challenges.filter((c) => c.enrollment && !known.has(c.enrollment.signing_pubkey)).length >= MAX_PENDING_ENROLLMENTS) {
        throw new Error("too many pending registrations");
      }
      let reserved: number | undefined;
      const expires = claimed?.expires ?? now + CHALLENGE_TTL;
      if (existing) {
        registrationSlot(existing.slot);
      } else if (previous) {
        freeSlot(occupied(state, e.signing_pubkey), previous.slot);
      } else if (claimed) {
        reserved = freeSlot(occupied(state, e.signing_pubkey), claimed.pairing_slot);
      } else {
        if (pool === "member") throw new Error("registration changed; request a new challenge");
        checkCapacity(state, true);
        checkPendingSlots(state);
        state.signups = checkSignups(state.signups, now);
        reserved = freeSlot(occupied(state, e.signing_pubkey), e.slot);
        if (!charged && client !== undefined) admitClient(client);
      }
      const challenge = randomBytes(32).toString("hex");
      const relay = newRelayChallenge();
      state.challenges.push({ challenge, origin, enrollment: e, generation: boundGeneration, pairing_slot: reserved, relay, expires });
      return { challenge, relay_challenge_pubkey: relay.publicKey };
    } catch (error) {
      if (claimed && error instanceof Error) return error;
      throw error;
    }
  });
}

export async function registerMember(raw: unknown, origin: string): Promise<Member> {
  const body = object(raw);
  fields(body, [...enrollmentFields, "challenge", "signature", "replacement_authorization", "relay_proof"]);
  const { challenge: rawChallenge, signature: rawSignature, replacement_authorization, relay_proof, ...identity } = body;
  const e = enrollment(identity);
  const challenge = hex(rawChallenge, 32);
  const signature = typeof rawSignature === "string" && /^[0-9a-f]{128,144}$/.test(rawSignature) ? Buffer.from(rawSignature, "hex") : null;
  if (!signature) throw new Error("invalid device signature");
  const now = Date.now();
  const seen = peekRegistry(now);
  if (!seen.challenges.some((c) => c.challenge === challenge && c.enrollment)) {
    let next: number | undefined;
    try { next = replacementGeneration(e, seen, seen.devices.find((d) => d.signing_pubkey === e.signing_pubkey)); } catch { next = undefined; }
    if (next === undefined || !seen.replacement_key || !replacementChallengeValid(seen.replacement_key, challenge, e, origin, next, now)) {
      throw new Error("unknown, expired or changed registration challenge");
    }
  }
  return changeRegistry("member", (state, now) => {
    const issued = state.challenges.find((c) => c.challenge === challenge && c.enrollment);
    if (issued) state.challenges = state.challenges.filter((c) => c !== issued);
    try {
      const existing = existingMember(e, state);
      const previous = checkDevice(e, state.devices);
      const next = replacementGeneration(e, state, previous);
      let relay = issued?.relay;
      if (next !== undefined) {
        const key = state.replacement_key;
        if (issued || !key || !replacementChallengeValid(key, challenge, e, origin, next, now)) {
          throw new Error("unknown, expired or changed registration challenge");
        }
        if (replacement_authorization === undefined) throw new Error("replacement authorization is required");
        const proof = Buffer.from(hex(replacement_authorization, 64), "hex");
        if (!verify(null, replacementMessage(e, origin, challenge, next), identityKey(e.signing_pubkey), proof)) throw new Error("replacement authorization does not verify");
        relay = replacementRelay(key, challenge);
      } else {
        if (!issued || issued.origin !== origin || JSON.stringify(issued.enrollment) !== JSON.stringify(e)) throw new Error("unknown, expired or changed registration challenge");
        if (issued.generation !== (previous?.generation ?? 0)) throw new Error("registration generation changed; request a new challenge");
      }
      const key = deviceKey(e.device_pubkey);
      const bytes = registrationMessage(e, origin, challenge);
      if (!verify("sha256", bytes, key, signature) && !(signature.length === 64 && verify("sha256", bytes, { key, dsaEncoding: "ieee-p1363" }, signature))) throw new Error("device signature does not verify");
      if (!relay || !verifyRelayProof(relay.privateKey, hex(relay_proof, 32), origin, e.signing_pubkey, e.relay_pubkey, challenge)) throw new Error("relay proof does not verify");
      if (state.access.some((m) => m.signing_pubkey !== e.signing_pubkey && m.relay_pubkey === e.relay_pubkey)) throw new Error("relay key already registered");
      let id: number;
      if (existing) {
        id = registrationSlot(existing.slot);
      } else if (previous) {
        id = freeSlot(occupied(state, e.signing_pubkey), previous.slot);
      } else {
        if (!issued || issued.pairing_slot === undefined) throw new Error("unknown, expired or changed registration challenge");
        checkCapacity(state, false);
        state.signups = checkSignups(state.signups, now);
        id = freeSlot(occupied(state, e.signing_pubkey), issued.pairing_slot);
        state.signups.push(now);
      }
      const member: Member = { slot: id, signing_pubkey: e.signing_pubkey, relay_pubkey: e.relay_pubkey, advertise_url: e.advertise_url, ...lokiSignerField(e.lokisigner_url) };
      if (!previous || next !== undefined) {
        const retired = previous ? [...previous.retired.filter((k) => k !== e.device_pubkey), previous.device_pubkey] : [];
        state.devices = [...state.devices.filter((d) => d !== previous), { slot: member.slot, signing_pubkey: e.signing_pubkey, device_pubkey: e.device_pubkey, generation: next ?? 1, retired }];
        state.challenges = state.challenges.filter((c) => c.enrollment?.signing_pubkey !== e.signing_pubkey);
      }
      state.access = [...state.access.filter((m) => m.slot !== member.slot), member];
      return member;
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      return error;
    }
  });
}

export async function readRegistrationBody(req: Request): Promise<unknown> {
  const reader = req.body?.getReader();
  if (!reader) throw new Error("missing registration body");
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > 4096) { await reader.cancel(); throw new Error("registration too large"); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}
