"use client";

import React, { useEffect, useState } from "react";

interface ExplanationItem {
  feature: string;
  shap_value: number;
}

interface FlowAnalysisResult {
  id?: number;
  created_at?: string;
  src_ip?: string;
  dst_ip?: string;
  alert: boolean;
  severity: string;
  attack_category: string;
  confidence: number;
  anomaly_score: number;
  is_anomaly: boolean;
  explanations: ExplanationItem[];
}

interface FlowStats {
  total_flows: number;
  total_alerts: number;
  severity_counts: Record<string, number>;
}

const PRESET_FLOWS: Record<string, Record<string, unknown>> = {
  Normal: {
    src_ip: "10.0.1.12",
    dst_ip: "10.0.1.50",
    src_port: 51422,
    dst_port: 443,
    protocol: "tcp",
    src_bytes: 1450,
    dst_bytes: 6800,
    pkt_rate: 24.5,
  },
  DoS: {
    src_ip: "10.0.2.88",
    dst_ip: "10.0.1.10",
    src_port: 49152,
    dst_port: 80,
    protocol: "tcp",
    src_bytes: 95000,
    dst_bytes: 0,
    pkt_rate: 5200.0,
  },
  PortScan: {
    src_ip: "10.0.3.44",
    dst_ip: "10.0.1.25",
    src_port: 41000,
    dst_port: 22,
    protocol: "tcp",
    src_bytes: 120,
    dst_bytes: 40,
    pkt_rate: 1850.0,
  },
};

export default function HomePage() {
  const [payloadText, setPayloadText] = useState<string>(
    JSON.stringify(PRESET_FLOWS.DoS, null, 2)
  );
  const [latestResult, setLatestResult] = useState<FlowAnalysisResult | null>(
    null
  );
  const [flows, setFlows] = useState<FlowAnalysisResult[]>([]);
  const [stats, setStats] = useState<FlowStats | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  async function loadDashboardData() {
    try {
      const [statsRes, flowsRes] = await Promise.all([
        fetch("/api/v1/flows/stats"),
        fetch("/api/v1/flows?limit=10"),
      ]);
      if (statsRes.ok) {
        setStats(await statsRes.json());
      }
      if (flowsRes.ok) {
        setFlows(await flowsRes.json());
      }
    } catch {
      // Keep UI usable even if backend isn't running yet
    }
  }

  useEffect(() => {
    loadDashboardData();
  }, []);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const parsed = JSON.parse(payloadText);
      const res = await fetch("/api/v1/flows/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(errBody || `Request failed (${res.status})`);
      }
      const result: FlowAnalysisResult = await res.json();
      setLatestResult(result);
      await loadDashboardData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze flow");
    } finally {
      setLoading(false);
    }
  }

  function applyPreset(name: string) {
    setError(null);
    setPayloadText(JSON.stringify(PRESET_FLOWS[name], null, 2));
  }

  return (
    <main style={{ maxWidth: 1120, margin: "0 auto", padding: "32px 20px" }}>
      <header style={{ marginBottom: 24 }}>
        <h1 style={{ margin: 0, fontSize: 28 }}>FlowSentry SOC Console</h1>
        <p style={{ margin: "6px 0 0", color: "#9da7b3" }}>
          Hybrid Isolation Forest + XGBoost threat detection with SHAP
          explanations
        </p>
      </header>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: 12,
          marginBottom: 24,
        }}
      >
        <div
          style={{
            background: "#131b2e",
            padding: 16,
            borderRadius: 10,
            border: "1px solid #22304d",
          }}
        >
          <div style={{ fontSize: 12, color: "#9da7b3" }}>TOTAL FLOWS</div>
          <div style={{ fontSize: 26, fontWeight: 700, marginTop: 4 }}>
            {stats ? stats.total_flows : 0}
          </div>
        </div>
        <div
          style={{
            background: "#131b2e",
            padding: 16,
            borderRadius: 10,
            border: "1px solid #22304d",
          }}
        >
          <div style={{ fontSize: 12, color: "#9da7b3" }}>TOTAL ALERTS</div>
          <div
            style={{
              fontSize: 26,
              fontWeight: 700,
              marginTop: 4,
              color: "#ff6b6b",
            }}
          >
            {stats ? stats.total_alerts : 0}
          </div>
        </div>
        <div
          style={{
            background: "#131b2e",
            padding: 16,
            borderRadius: 10,
            border: "1px solid #22304d",
          }}
        >
          <div style={{ fontSize: 12, color: "#9da7b3" }}>
            HIGH / CRITICAL
          </div>
          <div style={{ fontSize: 26, fontWeight: 700, marginTop: 4 }}>
            {stats
              ? (stats.severity_counts?.HIGH ?? 0) +
                (stats.severity_counts?.CRITICAL ?? 0)
              : 0}
          </div>
        </div>
      </section>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))",
          gap: 20,
          marginBottom: 28,
        }}
      >
        <form
          onSubmit={handleAnalyze}
          style={{
            background: "#131b2e",
            padding: 18,
            borderRadius: 10,
            border: "1px solid #22304d",
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 10,
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <h2 style={{ margin: 0, fontSize: 18 }}>Analyze Network Flow</h2>
            <div style={{ display: "flex", gap: 6 }}>
              {Object.keys(PRESET_FLOWS).map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => applyPreset(preset)}
                  style={{
                    padding: "4px 10px",
                    borderRadius: 6,
                    border: "1px solid #32466e",
                    background: "#1b2742",
                    color: "#e6edf3",
                    cursor: "pointer",
                    fontSize: 12,
                  }}
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>

          <textarea
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            rows={11}
            style={{
              width: "100%",
              boxSizing: "border-box",
              background: "#0b1020",
              color: "#e6edf3",
              border: "1px solid #22304d",
              borderRadius: 8,
              padding: 10,
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              fontSize: 13,
            }}
          />

          {error && (
            <div style={{ color: "#ff6b6b", marginTop: 8, fontSize: 13 }}>
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            style={{
              marginTop: 12,
              padding: "10px 18px",
              borderRadius: 8,
              border: "none",
              background: "#2563eb",
              color: "#ffffff",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            {loading ? "Analyzing..." : "Run Threat Analysis"}
          </button>
        </form>

        <div
          style={{
            background: "#131b2e",
            padding: 18,
            borderRadius: 10,
            border: "1px solid #22304d",
          }}
        >
          <h2 style={{ margin: "0 0 12px", fontSize: 18 }}>
            Latest Verdict & SHAP Attribution
          </h2>
          {!latestResult ? (
            <p style={{ color: "#9da7b3", margin: 0 }}>
              Submit a network flow on the left to inspect classification,
              anomaly score, and top SHAP drivers.
            </p>
          ) : (
            <div>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                <span
                  style={{
                    padding: "4px 10px",
                    borderRadius: 999,
                    fontSize: 12,
                    fontWeight: 700,
                    background: latestResult.alert ? "#7f1d1d" : "#14532d",
                    color: latestResult.alert ? "#fecaca" : "#bbf7d0",
                  }}
                >
                  {latestResult.alert ? "ALERT TRIGGERED" : "NO ALERT"}
                </span>
                <span
                  style={{
                    padding: "4px 10px",
                    borderRadius: 999,
                    fontSize: 12,
                    background: "#1e293b",
                  }}
                >
                  Category: <strong>{latestResult.attack_category}</strong>
                </span>
                <span
                  style={{
                    padding: "4px 10px",
                    borderRadius: 999,
                    fontSize: 12,
                    background: "#1e293b",
                  }}
                >
                  Severity: <strong>{latestResult.severity}</strong>
                </span>
              </div>

              <div
                style={{
                  marginTop: 14,
                  fontSize: 14,
                  color: "#cbd5e1",
                  display: "grid",
                  gap: 6,
                }}
              >
                <div>Confidence: {latestResult.confidence}</div>
                <div>
                  Anomaly Score: {latestResult.anomaly_score} (Anomaly:{" "}
                  {String(latestResult.is_anomaly)})
                </div>
              </div>

              <div style={{ marginTop: 16 }}>
                <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
                  Top SHAP Explanations
                </div>
                {latestResult.explanations?.length ? (
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {latestResult.explanations.map((item) => (
                      <li key={item.feature} style={{ marginBottom: 4 }}>
                        <code>{item.feature}</code>: {item.shap_value}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div style={{ color: "#9da7b3", fontSize: 13 }}>
                    No feature attributions returned for non-alert flow.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </section>

      <section
        style={{
          background: "#131b2e",
          padding: 18,
          borderRadius: 10,
          border: "1px solid #22304d",
        }}
      >
        <h2 style={{ margin: "0 0 12px", fontSize: 18 }}>Recent Flows</h2>
        <div style={{ overflowX: "auto" }}>
          <table
            style={{
              width: "100%",
              borderCollapse: "collapse",
              fontSize: 13,
            }}
          >
            <thead>
              <tr style={{ borderBottom: "1px solid #22304d", textAlign: "left" }}>
                <th style={{ padding: 8 }}>ID</th>
                <th style={{ padding: 8 }}>Source</th>
                <th style={{ padding: 8 }}>Destination</th>
                <th style={{ padding: 8 }}>Category</th>
                <th style={{ padding: 8 }}>Severity</th>
                <th style={{ padding: 8 }}>Confidence</th>
                <th style={{ padding: 8 }}>Alert</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f, idx) => (
                <tr
                  key={f.id ?? idx}
                  style={{ borderBottom: "1px solid #1b263d" }}
                >
                  <td style={{ padding: 8 }}>{f.id ?? idx + 1}</td>
                  <td style={{ padding: 8 }}>{f.src_ip || "-"}</td>
                  <td style={{ padding: 8 }}>{f.dst_ip || "-"}</td>
                  <td style={{ padding: 8 }}>{f.attack_category}</td>
                  <td style={{ padding: 8 }}>{f.severity}</td>
                  <td style={{ padding: 8 }}>{f.confidence}</td>
                  <td style={{ padding: 8 }}>{f.alert ? "YES" : "NO"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}