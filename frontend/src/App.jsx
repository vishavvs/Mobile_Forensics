import { useEffect, useState } from "react";
import TimelineView from "./TimelineView.jsx";

const API_BASE_URL =
  import.meta.env?.VITE_API_BASE_URL || "http://127.0.0.1:8000";

function formatFileSize(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes) || bytes < 0) {
    return "Unknown size";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatApiSignature(inv) {
  if (!inv) return "";
  const base = `${inv.target_class || ""}.${inv.target_method || ""}${inv.target_descriptor || ""}`;
  return inv.count > 1 ? `${base} (x${inv.count})` : base;
}

function getApiTags(inv) {
  const tags = [];
  if (inv?.is_android_framework) tags.push("Android Framework");
  if (inv?.is_java_networking) tags.push("Java Networking");
  if (inv?.is_system_runtime) tags.push("System/Runtime API");
  return tags;
}

export default function App() {
  const [backendStatus, setBackendStatus] = useState({
    state: "checking",
    message: "Checking FastAPI backend...",
  });
  const [selectedFile, setSelectedFile] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [report, setReport] = useState(null);
  const [activeTab, setActiveTab] = useState("apk");

  async function checkBackendHealth() {
    setBackendStatus({
      state: "checking",
      message: "Checking FastAPI backend...",
    });
    try {
      const response = await fetch(`${API_BASE_URL}/api/health`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = await response.json();
      if (data?.status === "ok") {
        setBackendStatus({
          state: "online",
          message: `Backend Online (${data.service || "CargoForensics API"} v${data.version || "0.1.0"})`,
        });
      } else {
        setBackendStatus({
          state: "offline",
          message: "Backend responded with unexpected health payload.",
        });
      }
    } catch {
      setBackendStatus({
        state: "offline",
        message: `Backend Offline — start Uvicorn on ${API_BASE_URL}`,
      });
    }
  }

  useEffect(() => {
    checkBackendHealth();
  }, []);

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null;
    setSelectedFile(file);
    setErrorMessage("");
  }

  function handleClearReport() {
    setReport(null);
    setErrorMessage("");
  }

  async function handleAnalyzeSubmit(event) {
    event.preventDefault();
    if (isAnalyzing) return;

    if (!selectedFile) {
      setErrorMessage("Please select an .apk file before starting analysis.");
      return;
    }

    setIsAnalyzing(true);
    setErrorMessage("");

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch(`${API_BASE_URL}/api/analyze`, {
        method: "POST",
        body: formData,
      });

      let payload = null;
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }

      if (!response.ok) {
        const detail =
          payload?.detail ||
          `Analysis request failed with HTTP status ${response.status}.`;
        throw new Error(detail);
      }

      setReport(payload);
    } catch (err) {
      setReport(null);
      setErrorMessage(
        err?.message ||
          `Unable to reach analysis backend at ${API_BASE_URL}/api/analyze.`
      );
    } finally {
      setIsAnalyzing(false);
    }
  }

  const metadata = report?.metadata || {};
  const permissions = report?.permissions || {};
  const permissionItems = Array.isArray(permissions.items) ? permissions.items : [];
  const manifest = report?.manifest || {};
  const components = manifest.components || {};
  const dexInventory = report?.dex_inventory || {};
  const dexFiles = Array.isArray(dexInventory.dex_files) ? dexInventory.dex_files : [];
  const invocations = report?.method_invocations || {};
  const invocationDexFiles = Array.isArray(invocations.dex_files) ? invocations.dex_files : [];
  const behaviour = report?.behaviour_detection || {};
  const rules = Array.isArray(behaviour.rules) ? behaviour.rules : [];
  const network = report?.network_indicators || {};
  const httpUrls = Array.isArray(network.http_urls) ? network.http_urls : [];
  const ipUrls = Array.isArray(network.ip_urls) ? network.ip_urls : [];
  const standaloneDomains = Array.isArray(network.standalone_domains)
    ? network.standalone_domains
    : [];
  const disclaimers = report?.disclaimers || {};

  const componentGroups = [
    { key: "activity", label: "Activities" },
    { key: "service", label: "Services" },
    { key: "receiver", label: "Broadcast Receivers" },
    { key: "provider", label: "Content Providers" },
  ];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <span className="eyebrow">STATIC ANDROID APK FORENSICS</span>
          <h1>CargoForensics v0.1</h1>
          <p className="subtitle">
            Verifiable static bytecode &amp; manifest evidence extractor (non-runtime)
          </p>
        </div>

        <div className="health-box">
          <span className={`status-pill status-${backendStatus.state}`}>
            <span className="status-dot" />
            {backendStatus.message}
          </span>
          <button
            type="button"
            className="btn-secondary"
            onClick={checkBackendHealth}
            disabled={backendStatus.state === "checking"}
          >
            Check Health
          </button>
        </div>
      </header>

      <main className="container">
        <nav className="tab-bar" aria-label="CargoForensics Sections">
          <button
            type="button"
            className={`tab-btn ${activeTab === "apk" ? "tab-active" : ""}`}
            onClick={() => setActiveTab("apk")}
          >
            APK Static Analysis
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "timeline" ? "tab-active" : ""}`}
            onClick={() => setActiveTab("timeline")}
          >
            Mobile Evidence Timeline
          </button>
        </nav>

        {activeTab === "apk" ? (
          <>
            <section className="panel upload-panel">
              <h2>1. Upload Target APK</h2>
              <p className="panel-hint">
                Select an Android application package (<code>.apk</code>) for static inspection.
                Files are analyzed transiently and removed immediately after extraction.
              </p>

              <form className="upload-form" onSubmit={handleAnalyzeSubmit}>
                <label className="file-picker">
                  <input
                    type="file"
                    accept=".apk,application/vnd.android.package-archive"
                    onChange={handleFileChange}
                    disabled={isAnalyzing}
                  />
                  <span className="file-picker-label">
                    {selectedFile ? "Change APK File" : "Choose .apk File"}
                  </span>
                </label>

                {selectedFile ? (
                  <div className="selected-file-meta">
                    <div>
                      <span className="meta-caption">Selected File:</span>{" "}
                      <strong>{selectedFile.name}</strong>
                    </div>
                    <div>
                      <span className="meta-caption">File Size:</span>{" "}
                      <code>{formatFileSize(selectedFile.size)}</code>
                    </div>
                  </div>
                ) : (
                  <div className="selected-file-meta empty">
                    No APK file selected yet.
                  </div>
                )}

                <button
                  type="submit"
                  className="btn-primary"
                  disabled={!selectedFile || isAnalyzing}
                >
                  {isAnalyzing ? "Analyzing APK..." : "Analyze APK"}
                </button>

                {report && (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={handleClearReport}
                    disabled={isAnalyzing}
                  >
                    Clear Report
                  </button>
                )}
              </form>

              {isAnalyzing && (
                <div className="banner banner-info" role="status">
                  <span className="spinner" />
                  Running static APK extraction, DEX bytecode inspection, and heuristic rules...
                </div>
              )}

              {errorMessage && (
                <div className="banner banner-error" role="alert">
                  <strong>Analysis Error:</strong> {errorMessage}
                </div>
              )}
            </section>

            {report && (
              <div className="report-stack">
                <section className="banner banner-notice">
                  <h3>Forensic Evidence Boundary (Static Analysis Only)</h3>
                  <p>
                    {disclaimers.static_only ||
                      "All findings are extracted statically from APK structure and DEX bytecode; static presence does not confirm runtime execution."}
                  </p>
                  <p>
                    {disclaimers.no_malware_verdict ||
                      "Behaviour detection rules surface heuristic static evidence indicators only and do not classify an application as spyware or malware."}
                  </p>
                </section>

                {/* APK Metadata & SHA-256 */}
                <section className="panel">
                  <div className="section-header">
                    <h2>APK Metadata &amp; Fingerprint</h2>
                    <span className="badge badge-neutral">Verified File Hash</span>
                  </div>
                  <div className="kv-grid">
                    <div className="kv-item">
                      <span className="kv-label">File Name</span>
                      <span className="kv-value">{metadata.file_name || "N/A"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-label">Package Name</span>
                      <code className="kv-value">{metadata.package_name || "N/A"}</code>
                    </div>
                    <div className="kv-item">
                      <span className="kv-label">Application Label</span>
                      <span className="kv-value">{metadata.app_label || "N/A"}</span>
                    </div>
                    <div className="kv-item kv-full">
                      <span className="kv-label">SHA-256 Digest</span>
                      <code className="kv-value mono-break">{metadata.sha256 || "N/A"}</code>
                    </div>
                  </div>
                </section>

                {/* Behaviour Detection Rules (BD-001 & BD-002) */}
                <section className="panel">
                  <div className="section-header">
                    <h2>Rule-Based Behaviour Detection</h2>
                    <span className="badge badge-neutral">
                      Rules Evaluated: {behaviour.total_rules_evaluated ?? rules.length} | Total
                      Findings: {behaviour.total_findings ?? 0}
                    </span>
                  </div>
                  <p className="panel-hint">
                    Static heuristic indicators derived from observed bytecode and Manifest references.
                    Expand each finding to inspect exact class, method, strings, APIs, and fields.
                  </p>

                  <div className="rules-grid">
                    {rules.map((rule) => {
                      const findings = Array.isArray(rule.findings) ? rule.findings : [];
                      return (
                        <article key={rule.rule_id} className="rule-card">
                          <div className="rule-card-header">
                            <div>
                              <span className="rule-id">{rule.rule_id}</span>
                              <h3>{rule.rule_name}</h3>
                            </div>
                            <span
                              className={`badge ${
                                findings.length > 0 ? "badge-warn" : "badge-muted"
                              }`}
                            >
                              {findings.length} {findings.length === 1 ? "Finding" : "Findings"}
                            </span>
                          </div>

                          {rule.relevance && (
                            <p className="rule-relevance">
                              <strong>Investigative Relevance:</strong> {rule.relevance}
                            </p>
                          )}

                          {rule.error && (
                            <div className="banner banner-error">
                              Rule Error: {rule.error}
                            </div>
                          )}

                          {findings.length === 0 ? (
                            <div className="empty-box">
                              No matching static indicators observed for {rule.rule_id}.
                            </div>
                          ) : (
                            <div className="findings-list">
                              {findings.map((finding, idx) => {
                                const matchedStrings = Array.isArray(finding.matched_strings)
                                  ? finding.matched_strings
                                  : [];
                                const matchedApis = Array.isArray(finding.matched_apis)
                                  ? finding.matched_apis
                                  : [];
                                const matchedFields = Array.isArray(finding.matched_fields)
                                  ? finding.matched_fields
                                  : [];
                                const matchedPermissions = Array.isArray(finding.matched_permissions)
                                  ? finding.matched_permissions
                                  : [];

                                return (
                                  <div
                                    key={`${rule.rule_id}-${finding.dex_name || "dex"}-${finding.caller_class || "cls"}-${finding.caller_method || "m"}-${idx}`}
                                    className="finding-item"
                                  >
                                    <div className="finding-summary">
                                      <div className="finding-location">
                                        <span className="dex-tag">{finding.dex_name || "DEX"}</span>
                                        <code>
                                          {finding.caller_class || "N/A"} &rarr;{" "}
                                          {finding.caller_method || "N/A"}
                                        </code>
                                      </div>
                                      <div className="finding-hypothesis">
                                        <span className="hypothesis-label">
                                          Static Hypothesis (Unconfirmed Runtime):
                                        </span>{" "}
                                        {finding.inferred_behaviour}
                                      </div>

                                      {finding.evidence_level && (
                                        <div className="evidence-tier">
                                          <strong>Evidence Strength:</strong> {finding.evidence_level}
                                        </div>
                                      )}

                                      {typeof finding.evidence_categories_count === "number" && (
                                        <div className="evidence-tier">
                                          <strong>Static Evidence Breadth:</strong>{" "}
                                          {finding.evidence_categories_count} of 3 static indicator
                                          categories matched
                                        </div>
                                      )}
                                    </div>

                                    <details className="evidence-details">
                                      <summary>
                                        Inspect Supporting Static Evidence (Class, Method, Strings,
                                        APIs, Fields)
                                      </summary>
                                      <div className="evidence-body">
                                        <div className="evidence-kv">
                                          <div>
                                            <span className="kv-label">Class</span>
                                            <code>{finding.caller_class || "N/A"}</code>
                                          </div>
                                          <div>
                                            <span className="kv-label">Method</span>
                                            <code>{finding.caller_method || "N/A"}</code>
                                          </div>
                                        </div>

                                        {"matched_permissions" in finding && (
                                          <div className="evidence-group">
                                            <h4>
                                              Observed Manifest Permissions (
                                              {matchedPermissions.length})
                                            </h4>
                                            {matchedPermissions.length > 0 ? (
                                              <ul className="code-list">
                                                {matchedPermissions.map((perm, pIdx) => (
                                                  <li key={`${perm}-${pIdx}`}>
                                                    <code>{perm}</code>
                                                  </li>
                                                ))}
                                              </ul>
                                            ) : (
                                              <p className="muted-text">
                                                None declared in AndroidManifest.xml
                                              </p>
                                            )}
                                          </div>
                                        )}

                                        {"matched_strings" in finding && (
                                          <div className="evidence-group">
                                            <h4>
                                              Observed String Literals ({matchedStrings.length})
                                            </h4>
                                            {matchedStrings.length > 0 ? (
                                              <ul className="code-list">
                                                {matchedStrings.map((str, sIdx) => (
                                                  <li key={`${str}-${sIdx}`}>
                                                    <code>&quot;{str}&quot;</code>
                                                  </li>
                                                ))}
                                              </ul>
                                            ) : (
                                              <p className="muted-text">None matched</p>
                                            )}
                                          </div>
                                        )}

                                        <div className="evidence-group">
                                          <h4>Observed API References ({matchedApis.length})</h4>
                                          {matchedApis.length > 0 ? (
                                            <ul className="code-list">
                                              {matchedApis.map((api, aIdx) => (
                                                <li
                                                  key={`${api.target_class}-${api.target_method}-${aIdx}`}
                                                >
                                                  <code>{formatApiSignature(api)}</code>
                                                  {getApiTags(api).map((tag) => (
                                                    <span key={tag} className="inline-tag">
                                                      {tag}
                                                    </span>
                                                  ))}
                                                </li>
                                              ))}
                                            </ul>
                                          ) : (
                                            <p className="muted-text">None observed</p>
                                          )}
                                        </div>

                                        {"matched_fields" in finding && (
                                          <div className="evidence-group">
                                            <h4>Observed Field References ({matchedFields.length})</h4>
                                            {matchedFields.length > 0 ? (
                                              <ul className="code-list">
                                                {matchedFields.map((fld, fIdx) => (
                                                  <li
                                                    key={`${fld.owner_class}-${fld.field_name}-${fIdx}`}
                                                  >
                                                    <code>
                                                      {fld.owner_class}.{fld.field_name}
                                                      {fld.field_type ? ` : ${fld.field_type}` : ""}
                                                    </code>
                                                  </li>
                                                ))}
                                              </ul>
                                            ) : (
                                              <p className="muted-text">None matched</p>
                                            )}
                                          </div>
                                        )}
                                      </div>
                                    </details>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </div>
                </section>

                {/* Permissions & Manifest Summary */}
                <div className="two-col">
                  <section className="panel">
                    <div className="section-header">
                      <h2>Declared Permissions</h2>
                      <span className="badge badge-neutral">
                        {permissions.unique_count ?? permissionItems.length} Unique
                      </span>
                    </div>
                    {permissionItems.length === 0 ? (
                      <div className="empty-box">
                        No permissions declared in AndroidManifest.xml.
                      </div>
                    ) : (
                      <ul className="code-list scrollable-list">
                        {permissionItems.map((perm, pIdx) => (
                          <li key={`${perm}-${pIdx}`}>
                            <code>{perm}</code>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  <section className="panel">
                    <div className="section-header">
                      <h2>Manifest Components</h2>
                      <span className="badge badge-neutral">
                        Target SDK (Declared):{" "}
                        {manifest.target_sdk !== null && manifest.target_sdk !== undefined
                          ? manifest.target_sdk
                          : "Not declared"}
                      </span>
                    </div>

                    <div className="stat-row">
                      {componentGroups.map((group) => {
                        const items = Array.isArray(components[group.key])
                          ? components[group.key]
                          : [];
                        return (
                          <div key={group.key} className="stat-chip">
                            <span className="stat-num">{items.length}</span>
                            <span className="stat-label">{group.label}</span>
                          </div>
                        );
                      })}
                    </div>

                    <details className="evidence-details">
                      <summary>Inspect Declared &amp; Inferred Component Details</summary>
                      <div className="evidence-body">
                        {componentGroups.map((group) => {
                          const items = Array.isArray(components[group.key])
                            ? components[group.key]
                            : [];
                          return (
                            <div key={group.key} className="evidence-group">
                              <h4>
                                {group.label} ({items.length})
                              </h4>
                              {items.length === 0 ? (
                                <p className="muted-text">None declared</p>
                              ) : (
                                <ul className="component-list">
                                  {items.map((comp, cIdx) => (
                                    <li
                                      key={`${group.key}-${comp.name || "unnamed"}-${cIdx}`}
                                    >
                                      <code>{comp.name}</code>
                                      <div className="comp-meta">
                                        Exported: <span>{String(comp.exported)}</span>
                                      </div>
                                    </li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </details>
                  </section>
                </div>

                {/* DEX Inventory & Method Invocations */}
                <div className="two-col">
                  <section className="panel">
                    <div className="section-header">
                      <h2>DEX Static Inventory</h2>
                      <span className="badge badge-neutral">
                        {dexInventory.total_dex_files ?? 0} DEX File(s)
                      </span>
                    </div>

                    <div className="stat-row">
                      <div className="stat-chip">
                        <span className="stat-num">{dexInventory.total_dex_files ?? 0}</span>
                        <span className="stat-label">DEX Files</span>
                      </div>
                      <div className="stat-chip">
                        <span className="stat-num">{dexInventory.total_classes ?? 0}</span>
                        <span className="stat-label">Classes</span>
                      </div>
                      <div className="stat-chip">
                        <span className="stat-num">{dexInventory.total_methods ?? 0}</span>
                        <span className="stat-label">Methods</span>
                      </div>
                    </div>

                    {dexInventory.error && (
                      <div className="banner banner-error">DEX Error: {dexInventory.error}</div>
                    )}

                    {dexFiles.length > 0 && (
                      <details className="evidence-details">
                        <summary>Inspect Classes &amp; Method Signatures</summary>
                        <div className="evidence-body scrollable-panel">
                          {dexFiles.map((dex, dIdx) => {
                            const classes = Array.isArray(dex.classes) ? dex.classes : [];
                            return (
                              <div key={`${dex.name || "dex"}-${dIdx}`} className="evidence-group">
                                <h4>
                                  {dex.name} (Classes: {dex.class_count ?? classes.length}, Methods:{" "}
                                  {dex.method_count ?? 0})
                                </h4>
                                {classes.map((cls, cIdx) => (
                                  <div
                                    key={`${cls.name || "cls"}-${cIdx}`}
                                    className="dex-class-block"
                                  >
                                    <code>{cls.name}</code>
                                    {Array.isArray(cls.methods) && cls.methods.length > 0 && (
                                      <ul className="code-list">
                                        {cls.methods.map((mSig, mIdx) => (
                                          <li key={`${cls.name}-${mSig}-${mIdx}`}>
                                            <code>{mSig}</code>
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>
                                ))}
                              </div>
                            );
                          })}
                        </div>
                      </details>
                    )}
                  </section>

                  <section className="panel">
                    <div className="section-header">
                      <h2>Method Invocation Summary</h2>
                      <span className="badge badge-neutral">Static Bytecode</span>
                    </div>

                    <div className="stat-row">
                      <div className="stat-chip">
                        <span className="stat-num">{invocations.total_raw_invocations ?? 0}</span>
                        <span className="stat-label">Raw Calls</span>
                      </div>
                      <div className="stat-chip">
                        <span className="stat-num">{invocations.unique_call_edges ?? 0}</span>
                        <span className="stat-label">Unique Edges</span>
                      </div>
                      <div className="stat-chip">
                        <span className="stat-num">
                          {invocations.android_framework_unique ?? 0}
                        </span>
                        <span className="stat-label">Android APIs</span>
                      </div>
                      <div className="stat-chip">
                        <span className="stat-num">{invocations.java_networking_unique ?? 0}</span>
                        <span className="stat-label">Java Net APIs</span>
                      </div>
                    </div>

                    <p className="panel-hint">
                      Methods with Strings: <strong>{invocations.methods_with_strings ?? 0}</strong>{" "}
                      | Methods with Field Reads:{" "}
                      <strong>{invocations.methods_with_field_reads ?? 0}</strong> | Correlated
                      Methods: <strong>{invocations.correlated_methods_count ?? 0}</strong>
                    </p>

                    {invocationDexFiles.length > 0 && (
                      <details className="evidence-details">
                        <summary>Inspect Caller &rarr; Callee Method Invocations</summary>
                        <div className="evidence-body scrollable-panel">
                          {invocationDexFiles.map((dex, dIdx) => {
                            const callers = (Array.isArray(dex.callers) ? dex.callers : []).filter(
                              (c) => Array.isArray(c.invocations) && c.invocations.length > 0
                            );
                            return (
                              <div key={`${dex.name || "dex"}-${dIdx}`} className="evidence-group">
                                <h4>
                                  {dex.name} (Unique Edges: {dex.unique_edges ?? 0})
                                </h4>
                                {callers.length === 0 ? (
                                  <p className="muted-text">No method invocations observed.</p>
                                ) : (
                                  callers.map((caller, cIdx) => (
                                    <div
                                      key={`${caller.caller_class}-${caller.caller_method}-${cIdx}`}
                                      className="dex-class-block"
                                    >
                                      <code>
                                        {caller.caller_class} &rarr; {caller.caller_method}
                                      </code>
                                      <ul className="code-list">
                                        {caller.invocations.map((inv, iIdx) => (
                                          <li
                                            key={`${inv.target_class}-${inv.target_method}-${iIdx}`}
                                          >
                                            <code>{formatApiSignature(inv)}</code>
                                            {getApiTags(inv).map((tag) => (
                                              <span key={tag} className="inline-tag">
                                                {tag}
                                              </span>
                                            ))}
                                          </li>
                                        ))}
                                      </ul>
                                    </div>
                                  ))
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </details>
                    )}
                  </section>
                </div>

                {/* Network Indicators */}
                <section className="panel">
                  <div className="section-header">
                    <h2>Statically Extracted Network Indicators</h2>
                    <span className="badge badge-neutral">
                      {httpUrls.length + ipUrls.length + standaloneDomains.length} Total Strings
                    </span>
                  </div>
                  <p className="panel-hint">
                    Extracted statically from DEX string pools, resources, and XML files. Presence of
                    a URL or domain does not confirm live network communication.
                  </p>

                  <div className="three-col">
                    <div className="sub-box">
                      <h4>HTTP/HTTPS URLs ({httpUrls.length})</h4>
                      {httpUrls.length === 0 ? (
                        <p className="muted-text">None found</p>
                      ) : (
                        <ul className="code-list">
                          {httpUrls.map((url, uIdx) => (
                            <li key={`${url}-${uIdx}`}>
                              <code className="mono-break">{url}</code>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="sub-box">
                      <h4>IP-Address URLs ({ipUrls.length})</h4>
                      {ipUrls.length === 0 ? (
                        <p className="muted-text">None found</p>
                      ) : (
                        <ul className="code-list">
                          {ipUrls.map((url, uIdx) => (
                            <li key={`${url}-${uIdx}`}>
                              <code className="mono-break">{url}</code>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="sub-box">
                      <h4>Standalone Domains ({standaloneDomains.length})</h4>
                      {standaloneDomains.length === 0 ? (
                        <p className="muted-text">None found</p>
                      ) : (
                        <ul className="code-list">
                          {standaloneDomains.map((dom, dIdx) => (
                            <li key={`${dom}-${dIdx}`}>
                              <code className="mono-break">{dom}</code>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </section>
              </div>
            )}
          </>
        ) : (
          <TimelineView apiBaseUrl={API_BASE_URL} />
        )}
      </main>
    </div>
  );
}