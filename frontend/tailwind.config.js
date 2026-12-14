/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#050811",
        panel: "#0B1221",
        telemetry: "#00F0FF",
        drift: "#F59E0B",
        sentinel: "#EF4444",
      },
      backdropBlur: {
        glass: "12px",
      },
    },
  },
  plugins: [],
};
