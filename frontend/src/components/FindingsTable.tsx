import { useState } from "react";
import { Finding } from "../hooks/useScan";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  findings: Finding[];
}

export function FindingsTable({ findings }: Props) {
  const [selected, setSelected] = useState<Finding | null>(null);

  return (
    <div className="mt-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-100">Findings</h3>
        <span className="text-xs text-slate-400">{findings.length} issues</span>
      </div>
      <div className="mt-3 overflow-x-auto">
        <table className="min-w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="px-2 py-1 font-medium">Vulnerability</th>
              <th className="px-2 py-1 font-medium">Severity</th>
              <th className="px-2 py-1 font-medium">Risk</th>
              <th className="px-2 py-1 font-medium">CWE</th>
              <th className="px-2 py-1 font-medium">Evidence</th>
              <th className="px-2 py-1 font-medium">Fix suggestion</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr
                key={f.id}
                className="cursor-pointer border-b border-slate-800/60 hover:bg-slate-800/60"
                onClick={() => setSelected(f)}
              >
                <td className="px-2 py-2 text-slate-100">{f.name}</td>
                <td className="px-2 py-2">
                  <SeverityBadge severity={f.severity} />
                </td>
                <td className="px-2 py-2 text-slate-200">{f.risk_score ?? "—"}</td>
                <td className="px-2 py-2 text-slate-300">{f.cwe_id}</td>
                <td className="max-w-md px-2 py-2 text-slate-300">
                  {f.evidence?.slice(0, 80)}
                  {f.evidence && f.evidence.length > 80 ? "…" : ""}
                </td>
                <td className="max-w-md px-2 py-2 text-slate-300">
                  {f.fix_suggestion?.slice(0, 80)}
                  {f.fix_suggestion && f.fix_suggestion.length > 80 ? "…" : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="fixed inset-0 z-20 flex items-center justify-center bg-black/60 p-4">
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-800 bg-slate-900 p-4 shadow-2xl">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h4 className="text-base font-semibold text-slate-50">{selected.name}</h4>
                <div className="mt-1 flex items-center gap-2">
                  <SeverityBadge severity={selected.severity} />
                  <span className="text-xs text-slate-400">CWE: {selected.cwe_id}</span>
                  <span className="text-xs text-slate-400">
                    Risk score: <span className="font-semibold text-slate-200">{selected.risk_score ?? "—"}</span>
                  </span>
                </div>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="rounded-full border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
            </div>
            <div className="mt-4 space-y-3 text-xs text-slate-200">
              {selected.fix_suggestion && (
                <section>
                  <h5 className="mb-1 font-semibold text-slate-100">Fix suggestion</h5>
                  <p className="whitespace-pre-wrap text-slate-200">{selected.fix_suggestion}</p>
                </section>
              )}
              {selected.evidence && (
                <section>
                  <h5 className="mb-1 font-semibold text-slate-100">Evidence</h5>
                  <p className="whitespace-pre-wrap text-slate-200">{selected.evidence}</p>
                </section>
              )}
              {selected.request && (
                <section>
                  <h5 className="mb-1 font-semibold text-slate-100">Request</h5>
                  <pre className="whitespace-pre-wrap rounded-md bg-slate-950/60 p-2 text-[11px] text-slate-200">
                    {JSON.stringify(selected.request, null, 2)}
                  </pre>
                </section>
              )}
              {selected.response_snippet && (
                <section>
                  <h5 className="mb-1 font-semibold text-slate-100">Response Snippet</h5>
                  <pre className="whitespace-pre-wrap rounded-md bg-slate-950/60 p-2 text-[11px] text-slate-200">
                    {selected.response_snippet}
                  </pre>
                </section>
              )}
              {selected.meta && (
                <section>
                  <h5 className="mb-1 font-semibold text-slate-100">Metadata</h5>
                  <pre className="whitespace-pre-wrap rounded-md bg-slate-950/60 p-2 text-[11px] text-slate-200">
                    {JSON.stringify(selected.meta, null, 2)}
                  </pre>
                </section>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

