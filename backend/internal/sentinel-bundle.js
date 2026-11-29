import fs from "node:fs";
import errs from "../lib/error.js";
import * as bundle from "../lib/sentinel/bundle.js";
import { PATHS } from "../lib/sentinel/compile.js";
import { download } from "../lib/sentinel/feeds.js";
import { feedURL } from "../lib/sentinel/validate.js";
import { sentinel as logger } from "../logger.js";
import internalAuditLog from "./audit-log.js";

const DIR = `${PATHS.dir}/bundle`;
const FILE = `${DIR}/bundle.json`;
const SETTINGS_FILE = `${PATHS.dir}/bundle-settings.json`;
const CHECK_MS = 24 * 3600 * 1000;

let active = null;
let source = "builtin";
let installedAt = null;
let checkedAt = null;
let lastError = "";
let timer = null;
// called after a new bundle is active (redeploys the gateway configuration)
let onUpdated = async () => {};

const readSettings = () => {
	try {
		const s = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
		return { url: typeof s.url === "string" ? s.url : "", auto_update: s.auto_update === true };
	} catch {
		return { url: "", auto_update: false };
	}
};

const writeAtomic = (file, content, mode = 0o640) => {
	const tmp = `${file}.tmp`;
	fs.writeFileSync(tmp, content, { mode });
	fs.renameSync(tmp, file);
};

const getBytes = async (url) => {
	const chunks = [];
	await download(url, bundle.MAX_BUNDLE_BYTES, (c) => chunks.push(c), { accept: "*/*", binary: true });
	return Buffer.concat(chunks);
};

const internalBundle = {
	/**
	 * Loads the built-in bundle and, when it is newer and validly signed, the installed one.
	 */
	init: (updated) => {
		if (updated) onUpdated = updated;
		active = bundle.defaultBundle();
		source = "builtin";
		try {
			const data = fs.readFileSync(FILE);
			const sig = fs.readFileSync(`${FILE}.sig`, "utf8");
			bundle.verify(data, sig);
			const b = bundle.parse(data);
			if (b.serial > active.serial) {
				active = b;
				source = "installed";
				installedAt = fs.statSync(FILE).mtime.toISOString();
			}
		} catch (err) {
			if (err.code !== "ENOENT") {
				logger.warn(`Installed Sentinel rule bundle not used (${err.message}); using the built-in bundle`);
			}
		}
	},

	start: () => {
		if (timer) return;
		const check = () => {
			const set = readSettings();
			if (set.auto_update && set.url) {
				internalBundle.check().catch((err) => logger.warn(`Rule bundle update check failed: ${err.message}`));
			}
		};
		setTimeout(check, 60 * 1000);
		timer = setInterval(check, CHECK_MS);
	},

	active: () => {
		if (!active) internalBundle.init();
		return active;
	},

	status: () => {
		const b = internalBundle.active();
		return {
			serial: b.serial,
			version: b.version,
			published: b.published || null,
			source,
			signatures: b.signatures.length,
			templates: b.templates.length,
			installed_at: installedAt,
			checked_at: checkedAt,
			error: lastError,
			settings: readSettings(),
		};
	},

	/**
	 * Verifies and activates a bundle. Throws when the signature is not valid or the bundle
	 * is not newer than the active one.
	 */
	install: async (data, sig) => {
		const buf = Buffer.from(data);
		bundle.verify(buf, sig);
		const b = bundle.parse(buf);
		const cur = internalBundle.active().serial;
		if (b.serial <= cur) {
			const e = new Error(`this bundle (serial ${b.serial}) is not newer than the active one (serial ${cur})`);
			e.notNewer = true;
			throw e;
		}
		fs.mkdirSync(DIR, { recursive: true });
		const before = { active, source, installedAt };
		writeAtomic(FILE, buf);
		writeAtomic(`${FILE}.sig`, `${String(sig).trim()}\n`);
		active = b;
		source = "installed";
		installedAt = new Date().toISOString();
		try {
			await onUpdated();
		} catch (err) {
			// the gateway did not accept it: back to the previous bundle
			fs.rmSync(FILE, { force: true });
			fs.rmSync(`${FILE}.sig`, { force: true });
			({ active, source, installedAt } = before);
			throw err;
		}
		logger.info(`Sentinel rule bundle ${b.version} (serial ${b.serial}) installed`);
		return b;
	},

	/**
	 * Downloads <url> and <url>.sig and installs them when newer.
	 */
	check: async () => {
		const set = readSettings();
		if (!set.url) {
			throw new errs.ValidationError("no update URL is set");
		}
		checkedAt = new Date().toISOString();
		try {
			const data = await getBytes(set.url);
			const sig = (await getBytes(`${set.url}.sig`)).toString("utf8");
			await internalBundle.install(data, sig);
			lastError = "";
		} catch (err) {
			if (err.notNewer) {
				lastError = "";
			} else {
				lastError = err.message;
				throw new errs.ValidationError(err.message);
			}
		}
		return internalBundle.status();
	},

	// ------------------------------------------------------------------ API

	getStatus: async (access) => {
		await access.can("sentinel:get");
		return internalBundle.status();
	},

	setSettings: async (access, data) => {
		await access.can("sentinel:update");
		const url = String(data.url ?? "").trim();
		if (url) {
			try {
				feedURL(url);
			} catch (err) {
				throw new errs.ValidationError(err.message);
			}
		}
		const set = { url, auto_update: data.auto_update === true && !!url };
		fs.mkdirSync(PATHS.dir, { recursive: true });
		writeAtomic(SETTINGS_FILE, JSON.stringify(set));
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "sentinel-bundle",
			object_id: 0,
			meta: set,
		});
		return internalBundle.status();
	},

	checkNow: async (access) => {
		await access.can("sentinel:update");
		const before = internalBundle.active().serial;
		const st = await internalBundle.check();
		if (st.serial !== before) {
			await internalAuditLog.add(access, {
				action: "updated",
				object_type: "sentinel-bundle",
				object_id: 0,
				meta: { version: st.version, serial: st.serial },
			});
		}
		return st;
	},

	upload: async (access, data) => {
		await access.can("sentinel:update");
		try {
			if (data.bundle.length > bundle.MAX_BUNDLE_BYTES) {
				throw new Error("the bundle is larger than 8 MB");
			}
			await internalBundle.install(data.bundle, String(data.signature ?? ""));
		} catch (err) {
			throw new errs.ValidationError(err.message);
		}
		const st = internalBundle.status();
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "sentinel-bundle",
			object_id: 0,
			meta: { version: st.version, serial: st.serial },
		});
		return st;
	},

	templates: async (access) => {
		await access.can("sentinel:list");
		return internalBundle.active().templates.map((t) => ({
			id: t.id,
			cves: t.cves || [],
			severity: t.severity || "",
			products: t.products || "",
			title: t.title || {},
			description: t.description || {},
			false_positives: t.false_positives || {},
			needs_exempt: bundle.needsExempt(t),
		}));
	},
};

export default internalBundle;
