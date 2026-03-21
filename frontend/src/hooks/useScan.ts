import { useMutation, useQuery } from "@tanstack/react-query";
import { api } from "../api/client";

export interface ScanPayload {
  target_url: string;
  method: string;
  headers?: Record<string, string>;
  body?: Record<string, unknown>;
  auth_token?: string;
}

export interface Finding {
  id: number;
  name: string;
  severity: "Low" | "Medium" | "High" | "Critical" | "Info";
  cwe_id: string;
  evidence?: string;
  request?: Record<string, unknown>;
  response_snippet?: string;
  meta?: Record<string, unknown>;
  risk_score?: number;
  fix_suggestion?: string;
}

export function useCreateScan(onSuccess?: (id: number) => void) {
  return useMutation({
    mutationFn: async (payload: ScanPayload) => {
      const { data } = await api.post("/scan", payload);
      return data as { id: number; status: string };
    },
    onSuccess: (data) => {
      onSuccess?.(data.id);
    },
  });
}

export function useScanStatus(scanId?: number) {
  return useQuery({
    queryKey: ["scan", scanId],
    queryFn: async () => {
      if (!scanId) return null;
      const { data } = await api.get(`/scan/${scanId}`);
      return data as { id: number; status: string; target_url: string; method: string };
    },
    enabled: !!scanId,
    refetchInterval: (query) => {
      const data = query.state.data as any;
      if (!data) return 3000;
      return data.status === "completed" || data.status === "failed" ? false : 2000;
    },
  });
}

export function useScanReport(scanId?: number) {
  return useQuery({
    queryKey: ["report", scanId],
    queryFn: async () => {
      if (!scanId) return null;
      const { data } = await api.get(`/report/${scanId}`);
      return data as { scan_id: number; target_url: string; method: string; findings: Finding[] };
    },
    enabled: !!scanId,
    refetchInterval: 4000,
  });
}

export function useScanReportWhenComplete(scanId?: number, status?: string) {
  return useQuery({
    queryKey: ["report", scanId],
    queryFn: async () => {
      if (!scanId) return null;
      const { data } = await api.get(`/report/${scanId}`);
      return data as { scan_id: number; target_url: string; method: string; findings: Finding[] };
    },
    enabled: !!scanId && status === "completed",
  });
}

