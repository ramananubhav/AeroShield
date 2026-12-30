/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        socbg: "#0a0f1c",
        socpanel: "#0d1524",
        soccard: "#101828",
        socborder: "#1f2a40",
        brand: {
          DEFAULT: "#0070ba",
          light: "#009cde",
        },
      },
    },
  },
  plugins: [],
};
