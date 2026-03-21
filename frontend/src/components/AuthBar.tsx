import { FormEvent, useState } from "react";
import { api } from "../api/client";

export function AuthBar() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState<string | null>(localStorage.getItem("scanner_token"));
  const [error, setError] = useState<string | null>(null);

  const onLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const params = new URLSearchParams();
      params.append("username", email);
      params.append("password", password);
      const { data } = await api.post("/auth/token", params, {
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      });
      localStorage.setItem("scanner_token", data.access_token);
      setToken(data.access_token);
    } catch {
      setError("Invalid credentials");
    }
  };

  const onLogout = () => {
    localStorage.removeItem("scanner_token");
    setToken(null);
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-3">
      <div>
        <h1 className="text-lg font-semibold text-slate-50">API Security Scanner</h1>
        <p className="text-xs text-slate-400">Async API security testing dashboard</p>
      </div>
      {token ? (
        <div className="flex items-center gap-3">
          <span className="text-xs text-emerald-400">Authenticated</span>
          <button
            onClick={onLogout}
            className="rounded-md border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            Logout
          </button>
        </div>
      ) : (
        <form onSubmit={onLogin} className="flex flex-wrap items-center gap-2 text-xs">
          <input
            type="email"
            required
            placeholder="admin@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-40 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-50 placeholder:text-slate-500"
          />
          <input
            type="password"
            required
            placeholder="••••••••"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-32 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-50 placeholder:text-slate-500"
          />
          <button
            type="submit"
            className="rounded-md bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Login
          </button>
          {error && <span className="text-xs text-red-400">{error}</span>}
        </form>
      )}
    </div>
  );
}

