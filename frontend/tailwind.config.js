/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        canvas: "#050505",
        surface: "#0D0D0D",
        raised: "#141414",
        line: "#1F1F1F",
        "line-strong": "#404040",
        text: "#F5F5F5",
        "text-2": "#A3A3A3",
        "text-3": "#8C8C8C",
        action: "#FFFFFF",
        "action-text": "#050505",
        "signal-green": "#5CB98A",
        "signal-blue": "#6F9CF0",
        "signal-red": "#E5605E",
        bracket: "#525252",
      },
      fontFamily: {
        sans: ["'Geist Sans'", "Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["'Geist Mono'", "'JetBrains Mono'", "monospace"],
      },
      letterSpacing: {
        telemetry: "0.12em",
        headline: "-0.04em",
        panel: "-0.02em",
      },
    },
  },
  plugins: [],
}
