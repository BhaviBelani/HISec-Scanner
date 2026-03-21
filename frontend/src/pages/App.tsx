import { useState } from "react";
import { ScanForm } from "../components/ScanForm";
import { FindingsTable } from "../components/FindingsTable";
import { useScanReportWhenComplete, useScanStatus } from "../hooks/useScan";

export default function App() {
  const [activeScanId, setActiveScanId] = useState<number | undefined>(undefined);
  const { data: status } = useScanStatus(activeScanId);
  const { data: report } = useScanReportWhenComplete(activeScanId, status?.status);

  const exportReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `scan-report-${report.scan_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportPdf = () => {
    if (!report) return;
    // backend returns Content-Disposition attachment
    window.open(`${import.meta.env.VITE_API_BASE_URL || "http://localhost:8000"}/report/${report.scan_id}/pdf`, "_blank");
  };

  return (
    <div className="min-h-screen bg-gradient-to-b from-slate-950 via-slate-950 to-slate-900 px-4 py-6 text-slate-50">
      <div className="mx-auto max-w-6xl space-y-6">
        <header className="flex flex-col gap-1 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-3">
          <h1 className="text-lg font-semibold text-slate-50">API Security Scanner</h1>
          <p className="text-xs text-slate-400">
            Async API security testing dashboard. No login required – run scans directly.
          </p>
        </header>

        <div className="grid gap-6 lg:grid-cols-[minmax(0,1.2fr),minmax(0,1.3fr)]">
          <ScanForm onScanCreated={(id) => setActiveScanId(id)} />

          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-xl">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold text-slate-50">Scan Status & Report</h2>
                <p className="text-xs text-slate-400">
                  Track async scan progress and review issues.
                </p>
              </div>
              {report && (
                <div className="flex items-center gap-2">
                  <button
                    onClick={exportPdf}
                    className="rounded-md border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Export PDF
                  </button>
                  <button
                    onClick={exportReport}
                    className="rounded-md border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Export JSON
                  </button>
                </div>
              )}
            </div>

            <div className="rounded-md border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs text-slate-200">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-semibold text-slate-100">Current Scan</span>
                <span className="text-slate-400">
                  ID: {status?.id ?? "—"} • Status:{" "}
                  <span className="font-medium text-emerald-400">
                    {status?.status ?? "idle"}
                  </span>
                </span>
              </div>
              {status && (
                <p className="mt-1 text-slate-400">
                  {status.method} {status.target_url}
                </p>
              )}
            </div>

            {report && report.findings.length > 0 ? (
              <FindingsTable findings={report.findings} />
            ) : (
              <div className="mt-2 rounded-md border border-dashed border-slate-700 bg-slate-950/40 p-6 text-center text-xs text-slate-400">
                {status?.status === "running" || status?.status === "pending"
                  ? "Scan in progress… risk score and fix suggestions will appear after completion."
                  : status?.status === "failed"
                    ? "Scan failed. Try again or check backend logs."
                    : "No findings yet. Start a scan to see results."}
              </div>
            )}
          </div>
        </div>

        <footer className="pt-4 text-center text-[11px] text-slate-500">
          Built for security testing. Use only against systems you own or are authorized to test.
        </footer>
      </div>
    </div>
  );
}

