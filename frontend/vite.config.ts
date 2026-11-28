import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const localServer = {
  host: "127.0.0.1",
  port: 4173,
  strictPort: true,
  proxy: { "/api": "http://127.0.0.1:" + (process.env.WIRE_PORT ?? process.env.ITDS_PORT ?? 4174) },
};

export default defineConfig({
  plugins: [react()],
  server: localServer,
  preview: localServer,
});
