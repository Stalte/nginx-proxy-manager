/**
 * The rule bundle: request-body signatures (used by body inspection, corvus/body.lua) and
 * virtual-patch templates (security rules for known vulnerabilities). A default bundle
 * ships with the image. A newer bundle is accepted only when it is signed with the Corvus
 * bundle key (Ed25519) and its serial is higher, so it cannot be forged or downgraded.
 *
 * Ported from Corvus (control/internal/sigs), Apache-2.0. bundle-default.json is the
 * Corvus default bundle.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Corvus bundle signing key (the private key is kept offline by the Corvus project)
export const PUBLIC_KEY = "un7tFdaUU5/U547lHGyKsekX/+Q1iPnBGMOzLcYmMio=";
export const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;

const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const OPT_RE = /^[jomix]{0,6}$/;
// DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const BUNDLE_KEYS = new Set(["serial", "version", "published", "signatures", "templates"]);
const SIG_KEYS = new Set(["id", "pattern", "options", "description"]);
const TPL_KEYS = new Set(["id", "cves", "severity", "products", "title", "description", "false_positives", "groups"]);

const onlyKeys = (o, allowed, what) => {
	for (const k of Object.keys(o)) {
		if (!allowed.has(k)) throw new Error(`invalid bundle: unknown field "${k}" in ${what}`);
	}
};

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Parses and checks a bundle.
 *
 * @param   {Buffer|string} data
 * @returns {Object}
 * @throws  {Error}
 */
export const parse = (data) => {
	let b;
	try {
		b = JSON.parse(String(data));
	} catch (err) {
		throw new Error(`invalid bundle: ${err.message}`);
	}
	if (!isObj(b)) throw new Error("invalid bundle: not an object");
	onlyKeys(b, BUNDLE_KEYS, "the bundle");
	if (!Number.isSafeInteger(b.serial) || b.serial <= 0 || typeof b.version !== "string" || !b.version) {
		throw new Error("bundle has no serial/version");
	}
	const signatures = b.signatures ?? [];
	const templates = b.templates ?? [];
	if (!Array.isArray(signatures) || !Array.isArray(templates)) {
		throw new Error("invalid bundle: signatures and templates must be lists");
	}
	const seen = new Set();
	for (const s of signatures) {
		if (!isObj(s)) throw new Error("invalid signature");
		onlyKeys(s, SIG_KEYS, "a signature");
		const opts = s.options ?? "";
		if (
			typeof s.id !== "string" ||
			!ID_RE.test(s.id) ||
			seen.has(`s:${s.id}`) ||
			typeof s.pattern !== "string" ||
			!s.pattern ||
			s.pattern.length > 2048 ||
			typeof opts !== "string" ||
			!OPT_RE.test(opts)
		) {
			throw new Error(`invalid signature "${s.id}"`);
		}
		seen.add(`s:${s.id}`);
	}
	for (const t of templates) {
		if (!isObj(t)) throw new Error("invalid template");
		onlyKeys(t, TPL_KEYS, "a template");
		if (
			typeof t.id !== "string" ||
			!ID_RE.test(t.id) ||
			seen.has(`t:${t.id}`) ||
			!Array.isArray(t.groups) ||
			!t.groups.length ||
			!t.groups.every((g) => Array.isArray(g) && g.every(isObj)) ||
			!isObj(t.title) ||
			typeof t.title.en !== "string" ||
			!t.title.en
		) {
			throw new Error(`invalid template "${t.id}"`);
		}
		seen.add(`t:${t.id}`);
	}
	return { ...b, signatures, templates };
};

/**
 * Checks data against a detached base64 Ed25519 signature made with the bundle key.
 *
 * @throws {Error}
 */
export const verify = (data, sig, publicKey = PUBLIC_KEY) => {
	const pub = Buffer.from(publicKey, "base64");
	const raw = Buffer.from(String(sig ?? "").trim(), "base64");
	let ok = false;
	if (pub.length === 32 && raw.length === 64) {
		try {
			const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, pub]), format: "der", type: "spki" });
			ok = crypto.verify(null, Buffer.from(data), key, raw);
		} catch {
			ok = false;
		}
	}
	if (!ok) throw new Error("bundle signature is not valid");
};

let builtin = null;

/**
 * The bundle that ships with the image.
 */
export const defaultBundle = () => {
	if (!builtin) {
		const file = path.join(path.dirname(fileURLToPath(import.meta.url)), "bundle-default.json");
		builtin = parse(fs.readFileSync(file));
	}
	return builtin;
};

/**
 * Whether a template has an "{exempt}" IP-list placeholder.
 */
export const needsExempt = (t) => t.groups.some((g) => g.some((c) => (c.value || []).includes("{exempt}")));

/**
 * Security rule (as the rule API takes it) from a template. An "{exempt}" placeholder
 * becomes the given IP list, or its condition is dropped when no list is given.
 */
export const templateRule = (
	t,
	{ action = "log", status_code = 403, scope = "all", host_ids = [], exempt_list_id = 0 },
) => {
	const groups = [];
	for (const g of t.groups) {
		const out = [];
		for (const c of g) {
			const value = Array.isArray(c.value) ? c.value : [];
			if (value.length === 1 && value[0] === "{exempt}") {
				if (!(exempt_list_id > 0)) continue;
				out.push({ ...c, value: [`list:${exempt_list_id}`] });
			} else if (/^(not_)?matches$/.test(c.operator) && value.length === 1 && value[0].startsWith("(?i)")) {
				// a PCRE inline flag: rules spell case-insensitive matching as "ci"
				out.push({ ...c, value: [value[0].slice(4)], ci: true });
			} else {
				out.push({ ...c, value: [...value] });
			}
		}
		if (out.length) groups.push(out);
	}
	let name = t.title.en;
	if (Array.isArray(t.cves) && t.cves.length) {
		name = `[${t.cves[0]}] ${name}`;
	}
	const desc = typeof t.description?.en === "string" ? t.description.en : "";
	return {
		name: [...name].slice(0, 100).join(""),
		description: [...desc].slice(0, 500).join(""),
		enabled: true,
		action,
		status_code,
		scope,
		host_ids: scope === "hosts" ? host_ids : [],
		expression: { groups },
	};
};
