import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Em dev, o Vite (5173) faz proxy da API para o FastAPI (8000). Em producao, o
// FastAPI serve este build (dist/) e a API no mesmo host, sem proxy.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
  build: {
    outDir: "dist",
    chunkSizeWarningLimit: 1200,
  },
});
