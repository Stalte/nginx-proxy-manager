import EasyModal, { type InnerModalProps } from "ez-modal-react";
import { type ReactNode, useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import { createSentinelRuleFromTemplate, type SentinelTemplate } from "src/api/backend";
import { Button } from "src/components";
import { useInvalidateSentinel, useProxyHosts, useSentinelLists } from "src/hooks";
import { getLocale, intl, T } from "src/locale";
import { showObjectSuccess } from "src/notifications";

const text = (m: Record<string, string> | undefined) => (m ? m[getLocale(true)] || m.en || "" : "");

const showSentinelTemplateModal = (template: SentinelTemplate) => {
	EasyModal.show(SentinelTemplateModal, { template });
};

interface Props extends InnerModalProps {
	template: SentinelTemplate;
}

const SentinelTemplateModal = EasyModal.create(({ template: t, visible, remove }: Props) => {
	const invalidate = useInvalidateSentinel();
	const hosts = useProxyHosts();
	const lists = useSentinelLists();
	const [errorMsg, setErrorMsg] = useState<ReactNode | null>(null);
	const [busy, setBusy] = useState(false);
	const [action, setAction] = useState<"log" | "block">("log");
	const [scope, setScope] = useState<"all" | "hosts">("all");
	const [hostIds, setHostIds] = useState<number[]>([]);
	const [exemptListId, setExemptListId] = useState(0);
	const ipLists = (lists.data || []).filter((l) => l.kind === "ip");
	const fp = text(t.falsePositives);

	const onSubmit = async (e: React.FormEvent) => {
		e.preventDefault();
		if (busy) return;
		setBusy(true);
		setErrorMsg(null);
		try {
			await createSentinelRuleFromTemplate({ templateId: t.id, action, scope, hostIds, exemptListId });
			showObjectSuccess("sentinel.rule", "saved");
			invalidate();
			remove();
		} catch (err: any) {
			setErrorMsg(err.message);
		}
		setBusy(false);
	};

	return (
		<Modal show={visible} onHide={busy ? undefined : remove} size="lg">
			<form onSubmit={onSubmit}>
				<Modal.Header closeButton>
					<Modal.Title>{text(t.title)}</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<Alert variant="danger" show={!!errorMsg} onClose={() => setErrorMsg(null)} dismissible>
						{errorMsg}
					</Alert>
					<div className="mb-2">
						{t.cves.map((c) => (
							<span key={c} className="badge bg-secondary-lt me-1">
								{c}
							</span>
						))}
						<span className="text-secondary small">{t.products}</span>
					</div>
					<p>{text(t.description)}</p>
					{fp ? (
						<div className="alert alert-info small">
							<strong>
								<T id="sentinel.patch.false-positives" />
							</strong>{" "}
							{fp}
						</div>
					) : null}
					<div className="mb-3">
						<span className="form-label">
							<T id="sentinel.patch.action" />
						</span>
						<div className="form-selectgroup">
							{(["log", "block"] as const).map((a) => (
								<label key={a} className="form-selectgroup-item">
									<input
										type="radio"
										name="tpl-action"
										className="form-selectgroup-input"
										checked={action === a}
										onChange={() => setAction(a)}
									/>
									<span className="form-selectgroup-label">
										<T id={`sentinel.action.${a}`} />
									</span>
								</label>
							))}
						</div>
						<div className="form-hint">
							<T id="sentinel.patch.action.hint" />
						</div>
					</div>
					<div className="mb-3">
						<span className="form-label">
							<T id="sentinel.patch.hosts" />
						</span>
						<div className="form-selectgroup mb-2">
							{(["all", "hosts"] as const).map((s) => (
								<label key={s} className="form-selectgroup-item">
									<input
										type="radio"
										name="tpl-scope"
										className="form-selectgroup-input"
										checked={scope === s}
										onChange={() => setScope(s)}
									/>
									<span className="form-selectgroup-label">
										<T id={`sentinel.scope.${s}`} />
									</span>
								</label>
							))}
						</div>
						{scope === "hosts" ? (
							<div className="border rounded p-2" style={{ maxHeight: 160, overflowY: "auto" }}>
								{(hosts.data || []).map((h) => (
									<label key={h.id} className="form-check mb-1">
										<input
											type="checkbox"
											className="form-check-input"
											checked={hostIds.includes(h.id)}
											onChange={(e) =>
												setHostIds((ids) =>
													e.target.checked ? [...ids, h.id] : ids.filter((x) => x !== h.id),
												)
											}
										/>
										<span className="form-check-label">{h.domainNames.join(", ")}</span>
									</label>
								))}
							</div>
						) : null}
					</div>
					{t.needsExempt ? (
						<div className="mb-0">
							<label htmlFor="tpl-exempt" className="form-label">
								<T id="sentinel.patch.exempt" />
							</label>
							<select
								id="tpl-exempt"
								className="form-select"
								value={exemptListId}
								onChange={(e) => setExemptListId(Number(e.target.value))}
							>
								<option value={0}>{intl.formatMessage({ id: "sentinel.patch.exempt.none" })}</option>
								{ipLists.map((l) => (
									<option key={l.id} value={l.id}>
										{l.name}
									</option>
								))}
							</select>
							<div className="form-hint">
								<T id="sentinel.patch.exempt.hint" />
							</div>
						</div>
					) : null}
				</Modal.Body>
				<Modal.Footer>
					<Button onClick={remove} disabled={busy}>
						<T id="cancel" />
					</Button>
					<Button
						type="submit"
						actionType="primary"
						className="ms-auto bg-red"
						isLoading={busy}
						disabled={busy}
					>
						{intl.formatMessage({ id: "sentinel.patch.add" })}
					</Button>
				</Modal.Footer>
			</form>
		</Modal>
	);
});

export { showSentinelTemplateModal };
