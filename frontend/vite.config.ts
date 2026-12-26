import { fileURLToPath, URL } from "node:url";

import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vite";

const backendTarget = process.env.VITE_API_TARGET || "http://127.0.0.1:8000";

const securityHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy": "frame-ancestors 'none'",
};

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  server: {
    host: "0.0.0.0",
    port: 5173,
    headers: securityHeaders,
    proxy: {
      "/api": {
        target: backendTarget,
        changeOrigin: false,
      },
      "/oauth": {
        target: backendTarget,
        changeOrigin: false,
      },
      "/.well-known": {
        target: backendTarget,
        changeOrigin: false,
      },
    },
  },
  preview: {
    host: "0.0.0.0",
    port: 5173,
    headers: securityHeaders,
  },
});
