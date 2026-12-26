/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        socbg: "#050914",
        socpanel: "#0c1324",
        soccard: "#111b32",
        socborder: "#1e2e4f",
      },
    },
  },
  plugins: [],
};
