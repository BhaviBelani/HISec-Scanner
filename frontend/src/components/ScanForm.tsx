import { FormEvent, useState } from "react";
import { useCreateScan } from "../hooks/useScan";

interface Props {
  onScanCreated: (id: number) => void;
}

export function ScanForm({ onScanCreated }: Props) {
  const [targetUrl, setTargetUrl] = useState("");
  const [method, setMethod] = useState("GET");
  const [headers, setHeaders] = useState("");
  const [body, setBody] = useState("");
  const [authToken, setAuthToken] = useState("");

  const createScan = useCreateScan(onScanCreated);

  function parseKeyValueLines(input: string): Record<string, string> | undefined {
    if (!input.trim()) return undefined;
    const result: Record<string, string> = {};
    input
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .forEach((line) => {
        const [k, ...rest] = line.split(":");
        if (k && rest.length) {
          result[k.trim()] = rest.join(":").trim();
        }
      });
    return Object.keys(result).length ? result : undefined;
  }

  function parseJsonBody(input: string): Record<string, unknown> | undefined {
    if (!input.trim()) return undefined;
    try {
      return JSON.parse(input);
    } catch {
      return undefined;
    }
  }

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    createScan.mutate({
      target_url: targetUrl,
      method,
      headers: parseKeyValueLines(headers),
      body: parseJsonBody(body),
      auth_token: authToken || undefined,
    });
  };

  return (
    <form
      onSubmit={onSubmit}
      className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-xl"
    >
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-50">New API Scan</h2>
        {createScan.isPending && <span className="text-xs text-slate-400">Submitting...</span>}
      </div>
      <div className="grid gap-4 md:grid-cols-[120px,1fr]">
        <div className="flex flex-col gap-2">
          <label className="text-xs font-medium text-slate-300">HTTP Method</label>
          <select
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-50"
          >
            {["GET", "POST", "PUT", "DELETE"].map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-2">
          <label className="text-xs font-medium text-slate-300">Target Base URL</label>
          <input
            type="url"
            required
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://api.example.com/v1/resource"
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-50 placeholder:text-slate-500"
          />
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2">
          <label className="text-xs font-medium text-slate-300">
            Headers <span className="text-slate-500">(key: value per line)</span>
          </label>
          <textarea
            rows={4}
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
            className="min-h-[96px] rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-50 placeholder:text-slate-500"
            placeholder={"Content-Type: application/json\nX-Custom: value"}
          />
        </div>
        <div className="flex flex-col gap-2">
          <label className="text-xs font-medium text-slate-300">
            JSON Body <span className="text-slate-500">(optional)</span>
          </label>
          <textarea
            rows={4}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="min-h-[96px] rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-50 placeholder:text-slate-500"
            placeholder='{"id": 123, "name": "test"}'
          />
        </div>
      </div>

      <div className="flex flex-col gap-2">
        <label className="text-xs font-medium text-slate-300">
          Authentication Token <span className="text-slate-500">(optional Bearer token)</span>
        </label>
        <input
          type="text"
          value={authToken}
          onChange={(e) => setAuthToken(e.target.value)}
          className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-50 placeholder:text-slate-500"
          placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
        />
      </div>

      <button
        type="submit"
        disabled={createScan.isPending}
        className="inline-flex items-center justify-center rounded-md bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 shadow hover:bg-emerald-400 disabled:opacity-60"
      >
        Start Scan
      </button>
      {createScan.error && (
        <p className="text-xs text-red-400">Failed to start scan. Check console/network.</p>
      )}
    </form>
  );
}

