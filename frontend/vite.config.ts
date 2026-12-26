import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        manualChunks: {
          react: ["react", "react-dom"],
          icons: ["lucide-react"],
          leaflet: ["leaflet"],
          plotly: ["plotly.js-dist-min"],
        },
      },
    },
  },
  server: {
    proxy: {
      "/api": {
        target: "http://127.0.0.1:5001",
        ws: true,
      },
      "/dvd-proxy": {
        target: "http://127.0.0.1:5001",
        ws: true,
      },
      "/health": "http://127.0.0.1:5001",
    },
  },
});
