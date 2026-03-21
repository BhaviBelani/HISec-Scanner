/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        severity: {
          Low: "#22c55e",
          Medium: "#eab308",
          High: "#f97316",
          Critical: "#ef4444",
          Info: "#3b82f6"
        }
      }
    }
  },
  plugins: []
};

