import { useState } from "react";

function formatFileSize(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes) || bytes < 0) {
    return "Unknown size";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function TimelineView({ apiBaseUrl = "http://127.0.0.1:8000" }) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [timeline, setTimeline] = useState(null);

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null;
    setSelectedFile(file);
    setErrorMessage("");
  }

  async function handleLoadDemo() {
    if (isLoading) return;
    setIsLoading(true);
    setErrorMessage("");

    try {
      const response = await fetch(`${apiBaseUrl}/api/timeline/demo`);
      let payload = null;
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
      if (!response.ok) {
        throw new Error(
          payload?.detail || `Demo load failed with HTTP ${response.status}.`
        );
      }
      setSelectedFile(null);
      setTimeline(payload);
    } catch (err) {
      setTimeline(null);
      setErrorMessage(
        err?.message || "Unable to load synthetic demonstration dataset."
      );
    } finally {
      setIsLoading(false);
    }
  }

  async function handleGenerateSubmit(event) {
    event.preventDefault();
    if (isLoading) return;

    if (!selectedFile) {
      setErrorMessage("Please select a .json or .csv evidence file first.");
      return;
    }

    setIsLoading(true);
    setErrorMessage("");

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch(`${apiBaseUrl}/api/timeline`, {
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
        throw new Error(
          payload?.detail ||
            `Timeline generation failed with HTTP ${response.status}.`
        );
      }
      setTimeline(payload);
    } catch (err) {
      setTimeline(null);
      setErrorMessage(
        err?.message ||
          `Unable to reach timeline endpoint at ${apiBaseUrl}/api/timeline.`
      );
    } finally {
      setIsLoading(false);
    }
  }

  const summary = timeline?.summary || {};
  const chronological = Array.isArray(timeline?.chronological_events)
    ? timeline.chronological_events
    : [];
  const undated = Array.isArray(timeline?.undated_events)
    ? timeline.undated_events
    : [];
  const duplicateGroups = Array.isArray(timeline?.duplicate_groups)
    ? timeline.duplicate_groups
    : [];

  return (
    <div className="report-stack">
      <section className="panel">
        <div className="section-header">
          <h2>Mobile Evidence Timeline Generator</h2>
          <span className="badge badge-warn">SYNTHETIC / DEMONSTRATION DATA</span>
        </div>
        <p className="panel-hint">
          Upload a structured <code>.json</code> or <code>.csv</code> demonstration
          evidence file, or load the built-in synthetic dataset. Timestamps are
          normalized to UTC; missing or invalid timestamps are never invented and
          remain in a separate table.
        </p>

        <form className="upload-form" onSubmit={handleGenerateSubmit}>
          <label className="file-picker">
            <input
              type="file"
              accept=".json,.csv,application/json,text/csv"
              onChange={handleFileChange}
              disabled={isLoading}
            />
            <span className="file-picker-label">
              {selectedFile ? "Change JSON/CSV File" : "Choose .json / .csv"}
            </span>
          </label>

          {selectedFile ? (
            <div className="selected-file-meta">
              <div>
                <span className="meta-caption">Selected File:</span>{" "}
                <strong>{selectedFile.name}</strong>
              </div>
              <div>
                <span className="meta-caption">Size:</span>{" "}
                <code>{formatFileSize(selectedFile.size)}</code>
              </div>
            </div>
          ) : (
            <div className="selected-file-meta empty">
              No custom JSON/CSV file selected.
            </div>
          )}

          <button
            type="submit"
            className="btn-primary"
            disabled={!selectedFile || isLoading}
          >
            {isLoading ? "Generating..." : "Generate Timeline"}
          </button>

          <button
            type="button"
            className="btn-secondary timeline-demo-btn"
            onClick={handleLoadDemo}
            disabled={isLoading}
          >
            Load Synthetic Demo Dataset
          </button>
        </form>

        {isLoading && (
          <div className="banner banner-info" role="status">
            <span className="spinner" />
            Parsing records, normalizing timezones to UTC, and checking exact duplicates...
          </div>
        )}

        {errorMessage && (
          <div className="banner banner-error" role="alert">
            <strong>Timeline Error:</strong> {errorMessage}
          </div>
        )}
      </section>

      {timeline && (
        <>
          <section className="banner banner-synthetic">
            <h3>{timeline.data_classification || "SYNTHETIC / DEMONSTRATION DATA"}</h3>
            <p>{timeline.disclaimer}</p>
            <p className="muted-text">
              Source File: <code>{timeline.source_file}</code> ({timeline.source_format?.toUpperCase()})
            </p>
          </section>

          <section className="panel">
            <div className="section-header">
              <h2>Timeline Summary</h2>
              <span className="badge badge-neutral">
                {summary.total_records ?? 0} Total Record(s)
              </span>
            </div>

            <div className="stat-row">
              <div className="stat-chip">
                <span className="stat-num">{summary.chronological_count ?? 0}</span>
                <span className="stat-label">Chronological (UTC)</span>
              </div>
              <div className="stat-chip">
                <span className="stat-num">{summary.undated_count ?? 0}</span>
                <span className="stat-label">Undated / Unsequenced</span>
              </div>
              <div className="stat-chip">
                <span className="stat-num">{summary.missing_timestamp_count ?? 0}</span>
                <span className="stat-label">Missing Timestamps</span>
              </div>
              <div className="stat-chip">
                <span className="stat-num">{summary.invalid_timestamp_count ?? 0}</span>
                <span className="stat-label">Invalid Timestamps</span>
              </div>
              <div className="stat-chip">
                <span className="stat-num">{summary.duplicate_group_count ?? 0}</span>
                <span className="stat-label">Duplicate Groups</span>
              </div>
              <div className="stat-chip">
                <span className="stat-num">{summary.duplicate_records_flagged ?? 0}</span>
                <span className="stat-label">Flagged Duplicates</span>
              </div>
            </div>

            {timeline.empty_dataset_note && (
              <div className="empty-box">{timeline.empty_dataset_note}</div>
            )}

            <div className="sub-box">
              <h4>Duplicate &amp; Invalid-Record Summary</h4>
              <p className="panel-hint">{timeline.duplicate_criterion}</p>
              {duplicateGroups.length === 0 ? (
                <p className="muted-text">No exact duplicate groups detected.</p>
              ) : (
                <ul className="code-list">
                  {duplicateGroups.map((grp) => (
                    <li key={grp.duplicate_group_id}>
                      <code>{grp.duplicate_group_id}</code> ({grp.record_count} records) &mdash;
                      Primary: <code>{grp.primary_event_id}</code> | Members:{" "}
                      <code>{grp.event_ids.join(", ")}</code> | Refs:{" "}
                      <code>{grp.record_refs.join(", ")}</code>
                    </li>
                  ))}
                </ul>
              )}
              {(summary.missing_timestamp_count > 0 || summary.invalid_timestamp_count > 0) && (
                <p className="timeline-warn-note">
                  {summary.missing_timestamp_count} missing and{" "}
                  {summary.invalid_timestamp_count} invalid/unsequenced timestamp record(s)
                  were placed in the separate Undated / Invalid section below.
                </p>
              )}
            </div>
          </section>

          <section className="panel">
            <div className="section-header">
              <h2>Chronological Events (UTC Normalized)</h2>
              <span className="badge badge-neutral">
                {chronological.length} Event(s)
              </span>
            </div>

            {chronological.length === 0 ? (
              <div className="empty-box">
                No events with valid timezone-aware timestamps available to sequence.
              </div>
            ) : (
              <div className="timeline-table-wrap">
                <table className="timeline-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Normalized UTC</th>
                      <th>Original Timestamp</th>
                      <th>TZ</th>
                      <th>Event Type</th>
                      <th>Description</th>
                      <th>Source Artifact</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {chronological.map((ev) => (
                      <tr
                        key={ev.event_id}
                        className={ev.is_duplicate ? "row-duplicate" : ""}
                      >
                        <td>
                          <code>{ev.event_id}</code>
                          <div className="cell-sub">{ev.record_ref}</div>
                        </td>
                        <td>
                          <code>{ev.timestamp}</code>
                        </td>
                        <td>
                          <code>{ev.original_timestamp}</code>
                          {ev.timestamp_note && (
                            <div className="cell-sub">{ev.timestamp_note}</div>
                          )}
                        </td>
                        <td>
                          <code>{ev.timezone || "N/A"}</code>
                        </td>
                        <td>
                          <span className="inline-tag">{ev.event_type}</span>
                        </td>
                        <td>{ev.description}</td>
                        <td>
                          <code className="mono-break">{ev.source_artifact}</code>
                        </td>
                        <td>
                          {ev.is_duplicate ? (
                            <span className="badge badge-warn">
                              Duplicate of {ev.duplicate_of} ({ev.duplicate_group_id})
                            </span>
                          ) : ev.duplicate_group_id ? (
                            <span className="badge badge-neutral">
                              Original ({ev.duplicate_group_id})
                            </span>
                          ) : (
                            <span className="muted-text">Unique</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel">
            <div className="section-header">
              <h2>Undated / Invalid Timestamp Events (Unsequenced)</h2>
              <span className="badge badge-warn">
                {undated.length} Event(s)
              </span>
            </div>
            <p className="panel-hint">
              These records are intentionally kept separate from the chronological timeline
              because their timestamps are missing, unparseable, or lack timezone context.
            </p>

            {undated.length === 0 ? (
              <div className="empty-box">
                No missing or invalid timestamp records found.
              </div>
            ) : (
              <div className="timeline-table-wrap">
                <table className="timeline-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Status</th>
                      <th>Original Timestamp</th>
                      <th>TZ</th>
                      <th>Event Type</th>
                      <th>Description &amp; Reason</th>
                      <th>Source Artifact</th>
                    </tr>
                  </thead>
                  <tbody>
                    {undated.map((ev) => (
                      <tr key={ev.event_id}>
                        <td>
                          <code>{ev.event_id}</code>
                          <div className="cell-sub">{ev.record_ref}</div>
                        </td>
                        <td>
                          <span className="badge badge-warn">
                            {ev.timestamp_status}
                          </span>
                          {ev.is_duplicate && (
                            <div className="cell-sub">
                              Dup of {ev.duplicate_of}
                            </div>
                          )}
                        </td>
                        <td>
                          <code>
                            {ev.original_timestamp === null
                              ? "null"
                              : ev.original_timestamp === ""
                                ? '"" (empty)'
                                : ev.original_timestamp}
                          </code>
                        </td>
                        <td>
                          <code>{ev.timezone || "N/A"}</code>
                        </td>
                        <td>
                          <span className="inline-tag">{ev.event_type}</span>
                        </td>
                        <td>
                          <div>{ev.description}</div>
                          {ev.timestamp_note && (
                            <div className="cell-sub">{ev.timestamp_note}</div>
                          )}
                        </td>
                        <td>
                          <code className="mono-break">{ev.source_artifact}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}