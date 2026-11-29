import { IconCloudDownload, IconPlus } from "@tabler/icons-react";
import cn from "classnames";
import Alert from "react-bootstrap/Alert";
import type { SentinelTemplate } from "src/api/backend";
import { Button, LoadingPage } from "src/components";
import { useSentinelBundle, useSentinelRules, useSentinelTemplates } from "src/hooks";
import { formatDateTime, getLocale, T } from "src/locale";
import { showSentinelBundleModal, showSentinelTemplateModal } from "src/modals";

// text of a template in the UI language, else English
export const localText = (m: Record<string, string> | undefined) => (m ? m[getLocale(true)] || m.en || "" : "");

// the name a rule created from the template gets (backend lib/sentinel/bundle.js)
export const templateRuleName = (t: SentinelTemplate) =>
	[...(t.cves.length ? `[${t.cves[0]}] ${t.title.en}` : t.title.en)].slice(0, 100).join("");

const SEVERITY_COLOR: Record<string, string> = { critical: "red", high: "orange", medium: "yellow", low: "blue" };

export default function Patches() {
	const { data, isLoading, isError, error } = useSentinelTemplates();
	const bundle = useSentinelBundle();
	const rules = useSentinelRules();

	if (isLoading) {
		return <LoadingPage noLogo />;
	}
	if (isError) {
		return <Alert variant="danger">{error?.message || "Unknown error"}</Alert>;
	}
	const templates = data || [];
	const ruleNames = new Map((rules.data || []).map((r) => [r.name, r]));
	const b = bundle.data;

	return (
		<>
			<div className="card-body border-bottom py-3 d-flex align-items-center flex-wrap gap-2">
				<div className="text-secondary small me-auto">
					<T id="sentinel.patches.hint" />
					{b ? (
						<div className="mt-1">
							<T
								id="sentinel.bundle.summary"
								data={{ version: b.version, signatures: b.signatures, templates: b.templates }}
							/>
							<span
								className={cn(
									"badge ms-2",
									b.source === "installed" ? "bg-green-lt" : "bg-secondary-lt",
								)}
							>
								<T id={`sentinel.bundle.source.${b.source}`} />
							</span>
							{b.published ? (
								<span className="ms-2">{formatDateTime(b.published, getLocale())}</span>
							) : null}
						</div>
					) : null}
				</div>
				<Button size="sm" onClick={() => showSentinelBundleModal()}>
					<IconCloudDownload size={16} className="me-1" />
					<T id="sentinel.bundle.updates" />
				</Button>
			</div>
			{b?.error ? (
				<div className="card-body border-bottom py-2">
					<span className="text-warning small">
						<T id="sentinel.bundle.last-error" data={{ error: b.error }} />
					</span>
				</div>
			) : null}
			<div className="table-responsive">
				<table className="table table-vcenter card-table">
					<thead>
						<tr>
							<th>
								<T id="sentinel.patch" />
							</th>
							<th>
								<T id="sentinel.patch.affects" />
							</th>
							<th>
								<T id="sentinel.patch.severity" />
							</th>
							<th className="w-1" />
						</tr>
					</thead>
					<tbody>
						{templates.map((t) => {
							const rule = ruleNames.get(templateRuleName(t));
							return (
								<tr key={t.id}>
									<td style={{ maxWidth: 460 }}>
										<div className="fw-bold">{localText(t.title)}</div>
										<div className="small">
											{t.cves.map((c) => (
												<span key={c} className="badge bg-secondary-lt me-1">
													{c}
												</span>
											))}
										</div>
									</td>
									<td className="small text-secondary" style={{ maxWidth: 260 }}>
										{t.products}
									</td>
									<td>
										<span className={`badge bg-${SEVERITY_COLOR[t.severity] || "secondary"}-lt`}>
											<T id={`sentinel.patch.severity.${t.severity || "unknown"}`} />
										</span>
									</td>
									<td className="text-nowrap">
										{rule ? (
											<span
												className={cn(
													"badge",
													rule.enabled ? "bg-green-lt" : "bg-secondary-lt",
												)}
											>
												<T
													id={
														rule.enabled
															? rule.action === "block"
																? "sentinel.patch.blocking"
																: "sentinel.patch.logging"
															: "disabled"
													}
												/>
											</span>
										) : (
											<Button size="sm" onClick={() => showSentinelTemplateModal(t)}>
												<IconPlus size={16} className="me-1" />
												<T id="sentinel.patch.add" />
											</Button>
										)}
									</td>
								</tr>
							);
						})}
					</tbody>
				</table>
			</div>
		</>
	);
}
