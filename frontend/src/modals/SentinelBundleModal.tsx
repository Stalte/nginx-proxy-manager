import EasyModal, { type InnerModalProps } from "ez-modal-react";
import { type ReactNode, useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import {
	checkSentinelBundle,
	type SentinelBundle,
	saveSentinelBundleSettings,
	uploadSentinelBundle,
} from "src/api/backend";
import { Button, Loading } from "src/components";
import { useInvalidateSentinel, useSentinelBundle } from "src/hooks";
import { formatDateTime, getLocale, intl, T } from "src/locale";
import { showSuccess } from "src/notifications";

const showSentinelBundleModal = () => {
	EasyModal.show(SentinelBundleModal);
};

const SentinelBundleModal = EasyModal.create(({ visible, remove }: InnerModalProps) => {
	const { data, isLoading } = useSentinelBundle();
	if (isLoading || !data) {
		return (
			<Modal show={visible} onHide={remove}>
				<Loading noLogo />
			</Modal>
		);
	}
	return <BundleForm initial={data} visible={visible} remove={remove} />;
});

interface FormProps {
	initial: SentinelBundle;
	visible: boolean;
	remove: () => void;
}

function BundleForm({ initial, visible, remove }: FormProps) {
	const invalidate = useInvalidateSentinel();
	const [errorMsg, setErrorMsg] = useState<ReactNode | null>(null);
	const [busy, setBusy] = useState(false);
	const [status, setStatus] = useState(initial);
	const [url, setUrl] = useState(initial.settings.url);
	const [autoUpdate, setAutoUpdate] = useState(initial.settings.autoUpdate);
	const [file, setFile] = useState<File | null>(null);
	const [sig, setSig] = useState<File | null>(null);

	const run = async (fn: () => Promise<SentinelBundle>, done?: string) => {
		if (busy) return;
		setBusy(true);
		setErrorMsg(null);
		try {
			const before = status.serial;
			const st = await fn();
			setStatus(st);
			invalidate();
			if (done) {
				showSuccess(
					st.serial !== before
						? intl.formatMessage({ id: "sentinel.bundle.installed" }, { version: st.version })
						: intl.formatMessage({ id: done }),
				);
			}
		} catch (err: any) {
			setErrorMsg(err.message);
		}
		setBusy(false);
	};

	const onSubmit = (e: React.FormEvent) => {
		e.preventDefault();
		run(() => saveSentinelBundleSettings(url.trim(), autoUpdate), "sentinel.bundle.saved");
	};

	return (
		<Modal show={visible} onHide={busy ? undefined : remove} size="lg">
			<form onSubmit={onSubmit}>
				<Modal.Header closeButton>
					<Modal.Title>
						<T id="sentinel.bundle.updates" />
					</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<Alert variant="danger" show={!!errorMsg} onClose={() => setErrorMsg(null)} dismissible>
						{errorMsg}
					</Alert>
					<p className="mb-1">
						<T
							id="sentinel.bundle.summary"
							data={{
								version: status.version,
								signatures: status.signatures,
								templates: status.templates,
							}}
						/>
					</p>
					<p className="text-secondary small">
						{status.checkedAt ? (
							<T
								id="sentinel.bundle.checked"
								data={{ date: formatDateTime(status.checkedAt, getLocale()) }}
							/>
						) : null}
					</p>
					<div className="form-hint mb-3">
						<T id="sentinel.bundle.hint" />
					</div>
					<h4>
						<T id="sentinel.bundle.url" />
					</h4>
					<div className="input-group mb-2">
						<input
							className="form-control"
							type="url"
							maxLength={2048}
							placeholder="https://example.com/rules/bundle.json"
							value={url}
							onChange={(e) => setUrl(e.target.value)}
						/>
						<Button
							disabled={busy || !status.settings.url}
							onClick={() => run(checkSentinelBundle, "sentinel.bundle.up-to-date")}
						>
							<T id="sentinel.bundle.check" />
						</Button>
					</div>
					<label className="form-check mb-1">
						<input
							type="checkbox"
							className="form-check-input"
							checked={autoUpdate}
							disabled={!url.trim()}
							onChange={(e) => setAutoUpdate(e.target.checked)}
						/>
						<span className="form-check-label">
							<T id="sentinel.bundle.auto" />
						</span>
					</label>
					<div className="form-hint mb-4">
						<T id="sentinel.bundle.url.hint" />
					</div>
					<h4>
						<T id="sentinel.bundle.upload" />
					</h4>
					<div className="row g-2 align-items-end">
						<div className="col-md-5">
							<label htmlFor="bundle-file" className="form-label small">
								bundle.json
							</label>
							<input
								id="bundle-file"
								type="file"
								accept=".json,application/json"
								className="form-control"
								onChange={(e) => setFile(e.target.files?.[0] || null)}
							/>
						</div>
						<div className="col-md-5">
							<label htmlFor="bundle-sig" className="form-label small">
								bundle.json.sig
							</label>
							<input
								id="bundle-sig"
								type="file"
								accept=".sig"
								className="form-control"
								onChange={(e) => setSig(e.target.files?.[0] || null)}
							/>
						</div>
						<div className="col-md-2">
							<Button
								className="w-100"
								disabled={busy || !file || !sig}
								onClick={() =>
									file &&
									sig &&
									run(() => uploadSentinelBundle(file, sig), "sentinel.bundle.up-to-date")
								}
							>
								<T id="sentinel.bundle.install" />
							</Button>
						</div>
					</div>
				</Modal.Body>
				<Modal.Footer>
					<Button onClick={remove} disabled={busy}>
						<T id="action.close" />
					</Button>
					<Button
						type="submit"
						actionType="primary"
						className="ms-auto bg-red"
						isLoading={busy}
						disabled={busy}
					>
						{intl.formatMessage({ id: "save" })}
					</Button>
				</Modal.Footer>
			</form>
		</Modal>
	);
}

export { showSentinelBundleModal };
